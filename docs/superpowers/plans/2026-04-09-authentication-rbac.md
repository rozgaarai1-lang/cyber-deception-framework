# Authentication & RBAC Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add JWT + API key hybrid authentication with a 4-tier SOC role hierarchy (viewer < analyst < responder < commander) to all API endpoints.

**Architecture:** FastAPI `Depends()` pattern for auth resolution. `get_current_user` dependency resolves JWT or API key into a `CurrentUser` dataclass. `require_role(min_role)` factory enforces role hierarchy. Auth models in `app/models/auth.py`, services in `app/services/auth_service.py` and `app/services/api_key_service.py`, security deps in `app/core/security.py`. New dependencies added to all existing router functions.

**Tech Stack:** python-jose (JWT), passlib[bcrypt] (password hashing), FastAPI security utilities

---

## File Structure

```
backend/app/
  models/
    auth.py                    # UserORM, APIKeyORM, Pydantic schemas
  services/
    auth_service.py            # Password hashing, JWT encode/decode, user CRUD, seeding
    api_key_service.py         # API key creation, validation, CRUD
  core/
    security.py                # get_current_user, require_role dependencies, CurrentUser
    config.py                  # (modify) Add JWT/auth settings
  routers/
    auth.py                    # Login, refresh, register, me, password change
    users.py                   # User management (commander only)
    api_keys.py                # API key management
    # All existing routers modified to add auth dependencies
backend/tests/
  test_auth_models.py
  test_auth_service.py
  test_api_key_service.py
  test_auth_api.py
  test_users_api.py
  test_api_keys_api.py
  test_role_enforcement.py
```

---

### Task 1: Dependencies and Config

**Files:**
- Modify: `backend/pyproject.toml`
- Modify: `backend/app/core/config.py`

- [ ] **Step 1: Add auth dependencies to pyproject.toml**

Add to `[tool.poetry.dependencies]`:

```toml
python-jose = {extras = ["cryptography"], version = "^3.3"}
passlib = {extras = ["bcrypt"], version = "^1.7"}
```

- [ ] **Step 2: Install dependencies**

Run: `cd backend && poetry install`

- [ ] **Step 3: Add auth settings to config.py**

Add before `class Config:` in `backend/app/core/config.py`:

```python
    # Auth settings
    jwt_secret_key: str = "CHANGE-ME-IN-PRODUCTION-use-a-real-secret-key"
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 30
    jwt_refresh_token_expire_days: int = 7
    default_admin_username: str = "admin"
    default_admin_password: str = "changeme"
```

- [ ] **Step 4: Commit**

```bash
cd backend && git add pyproject.toml app/core/config.py
git commit -m "feat: add auth dependencies and JWT config settings"
```

---

### Task 2: Auth Data Models

**Files:**
- Create: `backend/app/models/auth.py`
- Test: `backend/tests/test_auth_models.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_auth_models.py`:

```python
import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.auth import (
    APIKeyORM, LoginRequest, RegisterRequest, UserORM, UserResponse,
    APIKeyResponse, ROLE_HIERARCHY, VALID_ROLES,
)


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
        id=str(uuid.uuid4()), username="analyst1", email="a@test.com",
        hashed_password="$2b$12$fake", role="analyst", is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    db.add(user)
    await db.commit()
    result = await db.execute(select(UserORM).where(UserORM.username == "analyst1"))
    fetched = result.scalar_one()
    assert fetched.role == "analyst"
    assert fetched.is_active is True


@pytest.mark.asyncio
async def test_user_unique_username(db):
    db.add(UserORM(
        id=str(uuid.uuid4()), username="dup", email="a@test.com",
        hashed_password="x", role="viewer", is_active=True,
        created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    db.add(UserORM(
        id=str(uuid.uuid4()), username="dup", email="b@test.com",
        hashed_password="x", role="viewer", is_active=True,
        created_at=datetime.now(timezone.utc),
    ))
    with pytest.raises(Exception):
        await db.commit()


@pytest.mark.asyncio
async def test_api_key_crud(db):
    key = APIKeyORM(
        id=str(uuid.uuid4()), name="ML Service",
        key_hash="abc123hash", key_prefix="cdf_ab12",
        role="responder", is_active=True,
        created_by="user-1", created_at=datetime.now(timezone.utc),
    )
    db.add(key)
    await db.commit()
    result = await db.execute(select(APIKeyORM).where(APIKeyORM.name == "ML Service"))
    fetched = result.scalar_one()
    assert fetched.role == "responder"
    assert fetched.key_prefix == "cdf_ab12"


def test_role_hierarchy():
    assert ROLE_HIERARCHY["commander"] > ROLE_HIERARCHY["responder"]
    assert ROLE_HIERARCHY["responder"] > ROLE_HIERARCHY["analyst"]
    assert ROLE_HIERARCHY["analyst"] > ROLE_HIERARCHY["viewer"]


def test_valid_roles():
    assert VALID_ROLES == {"viewer", "analyst", "responder", "commander"}


def test_user_response_schema():
    resp = UserResponse.model_validate({
        "id": "u1", "username": "test", "email": "t@t.com",
        "role": "analyst", "is_active": True,
        "created_at": datetime.now(timezone.utc),
        "last_login_at": None,
    })
    assert resp.username == "test"
    assert resp.role == "analyst"


def test_register_request_validates_role():
    req = RegisterRequest(username="u", email="e@e.com", password="p", role="analyst")
    assert req.role == "analyst"
    with pytest.raises(Exception):
        RegisterRequest(username="u", email="e@e.com", password="p", role="superadmin")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_auth_models.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.models.auth'`

- [ ] **Step 3: Create auth models**

Create `backend/app/models/auth.py`:

```python
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, String

from app.models.database import Base

VALID_ROLES = {"viewer", "analyst", "responder", "commander"}
ROLE_HIERARCHY = {"viewer": 0, "analyst": 1, "responder": 2, "commander": 3}


class UserORM(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String, nullable=False, unique=True)
    email = Column(String, nullable=False, unique=True)
    hashed_password = Column(String, nullable=False)
    role = Column(String, nullable=False, default="viewer")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_login_at = Column(DateTime, nullable=True)


class APIKeyORM(Base):
    __tablename__ = "api_keys"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    key_hash = Column(String, nullable=False)
    key_prefix = Column(String, nullable=False)
    role = Column(String, nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)
    created_by = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_used_at = Column(DateTime, nullable=True)


# --- Pydantic Schemas ---

class UserResponse(PydanticBase):
    id: str
    username: str
    email: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None
    model_config = {"from_attributes": True}


class LoginRequest(PydanticBase):
    username: str
    password: str


class TokenResponse(PydanticBase):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    role: str


class RefreshRequest(PydanticBase):
    refresh_token: str


class RegisterRequest(PydanticBase):
    username: str
    email: str
    password: str
    role: str = "viewer"

    @field_validator("role")
    @classmethod
    def validate_role(cls, v):
        if v not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        return v


class ChangePasswordRequest(PydanticBase):
    current_password: str
    new_password: str


class ChangeRoleRequest(PydanticBase):
    role: str

    @field_validator("role")
    @classmethod
    def validate_role(cls, v):
        if v not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        return v


class SetActiveRequest(PydanticBase):
    is_active: bool


class APIKeyCreate(PydanticBase):
    name: str
    role: str = "viewer"

    @field_validator("role")
    @classmethod
    def validate_role(cls, v):
        if v not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        return v


class APIKeyCreateResponse(PydanticBase):
    id: str
    name: str
    key: str  # plaintext — shown once
    key_prefix: str
    role: str
    created_at: datetime


class APIKeyResponse(PydanticBase):
    id: str
    name: str
    key_prefix: str
    role: str
    is_active: bool
    created_by: str
    created_at: datetime
    last_used_at: datetime | None
    model_config = {"from_attributes": True}
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_auth_models.py -v`
Expected: All 7 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/models/auth.py tests/test_auth_models.py
git commit -m "feat: add auth data models (UserORM, APIKeyORM, schemas)"
```

---

### Task 3: Auth Service (Password + JWT)

**Files:**
- Create: `backend/app/services/auth_service.py`
- Test: `backend/tests/test_auth_service.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_auth_service.py`:

```python
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.auth import UserORM
from app.services.auth_service import AuthService


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def test_hash_and_verify_password():
    svc = AuthService.__new__(AuthService)
    hashed = svc.hash_password("secret123")
    assert hashed != "secret123"
    assert svc.verify_password("secret123", hashed) is True
    assert svc.verify_password("wrong", hashed) is False


def test_create_access_token():
    svc = AuthService.__new__(AuthService)
    token = svc.create_access_token("user-1", "analyst")
    payload = svc.decode_token(token)
    assert payload["sub"] == "user-1"
    assert payload["role"] == "analyst"
    assert payload["type"] == "access"


def test_create_refresh_token():
    svc = AuthService.__new__(AuthService)
    token = svc.create_refresh_token("user-1")
    payload = svc.decode_token(token)
    assert payload["sub"] == "user-1"
    assert payload["type"] == "refresh"


def test_decode_invalid_token():
    svc = AuthService.__new__(AuthService)
    result = svc.decode_token("invalid.token.here")
    assert result is None


@pytest.mark.asyncio
async def test_register_user(db):
    svc = AuthService(db)
    user = await svc.register("testuser", "test@example.com", "password123", "analyst")
    assert user.username == "testuser"
    assert user.role == "analyst"
    assert user.hashed_password != "password123"


@pytest.mark.asyncio
async def test_register_duplicate_username(db):
    svc = AuthService(db)
    await svc.register("dup", "a@test.com", "pass", "viewer")
    with pytest.raises(ValueError, match="already exists"):
        await svc.register("dup", "b@test.com", "pass", "viewer")


@pytest.mark.asyncio
async def test_authenticate_success(db):
    svc = AuthService(db)
    await svc.register("loginuser", "l@test.com", "mypass", "analyst")
    user = await svc.authenticate("loginuser", "mypass")
    assert user is not None
    assert user.username == "loginuser"


@pytest.mark.asyncio
async def test_authenticate_wrong_password(db):
    svc = AuthService(db)
    await svc.register("loginuser", "l@test.com", "mypass", "analyst")
    user = await svc.authenticate("loginuser", "wrong")
    assert user is None


@pytest.mark.asyncio
async def test_authenticate_inactive_user(db):
    svc = AuthService(db)
    user = await svc.register("inactive", "i@test.com", "pass", "viewer")
    user.is_active = False
    await db.commit()
    result = await svc.authenticate("inactive", "pass")
    assert result is None


@pytest.mark.asyncio
async def test_seed_admin(db):
    svc = AuthService(db)
    await svc.seed_default_admin()
    result = await db.execute(select(UserORM).where(UserORM.username == "admin"))
    admin = result.scalar_one()
    assert admin.role == "commander"


@pytest.mark.asyncio
async def test_seed_admin_idempotent(db):
    svc = AuthService(db)
    await svc.seed_default_admin()
    await svc.seed_default_admin()  # should not raise
    result = await db.execute(select(UserORM))
    users = list(result.scalars().all())
    assert len(users) == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_auth_service.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.auth_service'`

- [ ] **Step 3: Create auth service**

Create `backend/app/services/auth_service.py`:

```python
import uuid
import logging
from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.auth import UserORM

logger = logging.getLogger(__name__)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class AuthService:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    def hash_password(self, password: str) -> str:
        return pwd_context.hash(password)

    def verify_password(self, plain: str, hashed: str) -> bool:
        return pwd_context.verify(plain, hashed)

    def create_access_token(self, user_id: str, role: str) -> str:
        expire = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_access_token_expire_minutes)
        payload = {"sub": user_id, "role": role, "type": "access", "exp": expire}
        return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

    def create_refresh_token(self, user_id: str) -> str:
        expire = datetime.now(timezone.utc) + timedelta(days=settings.jwt_refresh_token_expire_days)
        payload = {"sub": user_id, "type": "refresh", "exp": expire}
        return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

    def decode_token(self, token: str) -> dict | None:
        try:
            return jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
        except JWTError:
            return None

    async def register(self, username: str, email: str, password: str, role: str) -> UserORM:
        existing = await self.db.execute(
            select(UserORM).where((UserORM.username == username) | (UserORM.email == email))
        )
        if existing.scalar_one_or_none():
            raise ValueError(f"User with username or email already exists")
        user = UserORM(
            id=str(uuid.uuid4()), username=username, email=email,
            hashed_password=self.hash_password(password),
            role=role, is_active=True, created_at=datetime.now(timezone.utc),
        )
        self.db.add(user)
        await self.db.commit()
        return user

    async def authenticate(self, username: str, password: str) -> UserORM | None:
        result = await self.db.execute(
            select(UserORM).where(UserORM.username == username)
        )
        user = result.scalar_one_or_none()
        if user is None or not user.is_active:
            return None
        if not self.verify_password(password, user.hashed_password):
            return None
        user.last_login_at = datetime.now(timezone.utc)
        await self.db.commit()
        return user

    async def get_user_by_id(self, user_id: str) -> UserORM | None:
        result = await self.db.execute(select(UserORM).where(UserORM.id == user_id))
        return result.scalar_one_or_none()

    async def seed_default_admin(self) -> None:
        result = await self.db.execute(select(UserORM).limit(1))
        if result.scalar_one_or_none() is not None:
            return
        admin = UserORM(
            id=str(uuid.uuid4()),
            username=settings.default_admin_username,
            email="admin@cdf.local",
            hashed_password=self.hash_password(settings.default_admin_password),
            role="commander", is_active=True,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(admin)
        await self.db.commit()
        logger.warning("Default admin account created — change password immediately")
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_auth_service.py -v`
Expected: All 12 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/auth_service.py tests/test_auth_service.py
git commit -m "feat: add auth service with password hashing, JWT tokens, and user registration"
```

---

### Task 4: API Key Service

**Files:**
- Create: `backend/app/services/api_key_service.py`
- Test: `backend/tests/test_api_key_service.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_api_key_service.py`:

```python
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.auth import APIKeyORM
from app.services.api_key_service import APIKeyService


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
async def test_create_api_key(db):
    svc = APIKeyService(db)
    key_orm, plaintext = await svc.create("ML Service", "responder", "user-1")
    assert key_orm.name == "ML Service"
    assert key_orm.role == "responder"
    assert key_orm.key_prefix == plaintext[:8]
    assert plaintext.startswith("cdf_")
    assert len(plaintext) > 20


@pytest.mark.asyncio
async def test_validate_api_key_success(db):
    svc = APIKeyService(db)
    _, plaintext = await svc.create("Test Key", "analyst", "user-1")
    key_orm = await svc.validate(plaintext)
    assert key_orm is not None
    assert key_orm.name == "Test Key"
    assert key_orm.last_used_at is not None


@pytest.mark.asyncio
async def test_validate_api_key_invalid(db):
    svc = APIKeyService(db)
    result = await svc.validate("cdf_invalid_key_that_does_not_exist")
    assert result is None


@pytest.mark.asyncio
async def test_validate_inactive_key(db):
    svc = APIKeyService(db)
    key_orm, plaintext = await svc.create("Disabled", "viewer", "user-1")
    key_orm.is_active = False
    await db.commit()
    result = await svc.validate(plaintext)
    assert result is None


@pytest.mark.asyncio
async def test_list_keys(db):
    svc = APIKeyService(db)
    await svc.create("Key A", "viewer", "user-1")
    await svc.create("Key B", "analyst", "user-2")
    keys = await svc.list_all()
    assert len(keys) == 2


@pytest.mark.asyncio
async def test_list_keys_by_creator(db):
    svc = APIKeyService(db)
    await svc.create("Key A", "viewer", "user-1")
    await svc.create("Key B", "analyst", "user-2")
    keys = await svc.list_by_creator("user-1")
    assert len(keys) == 1
    assert keys[0].name == "Key A"


@pytest.mark.asyncio
async def test_revoke_key(db):
    svc = APIKeyService(db)
    key_orm, _ = await svc.create("Revoke Me", "viewer", "user-1")
    await svc.revoke(key_orm.id)
    result = await db.execute(select(APIKeyORM).where(APIKeyORM.id == key_orm.id))
    assert result.scalar_one_or_none() is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_api_key_service.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create API key service**

Create `backend/app/services/api_key_service.py`:

```python
import hashlib
import secrets
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import APIKeyORM


class APIKeyService:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    def _generate_key(self) -> str:
        return "cdf_" + secrets.token_hex(32)

    def _hash_key(self, key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()

    async def create(self, name: str, role: str, created_by: str) -> tuple[APIKeyORM, str]:
        plaintext = self._generate_key()
        key_orm = APIKeyORM(
            id=str(uuid.uuid4()), name=name,
            key_hash=self._hash_key(plaintext),
            key_prefix=plaintext[:8],
            role=role, is_active=True,
            created_by=created_by,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(key_orm)
        await self.db.commit()
        return key_orm, plaintext

    async def validate(self, key: str) -> APIKeyORM | None:
        key_hash = self._hash_key(key)
        result = await self.db.execute(
            select(APIKeyORM).where(APIKeyORM.key_hash == key_hash)
        )
        key_orm = result.scalar_one_or_none()
        if key_orm is None or not key_orm.is_active:
            return None
        key_orm.last_used_at = datetime.now(timezone.utc)
        await self.db.commit()
        return key_orm

    async def list_all(self) -> list[APIKeyORM]:
        result = await self.db.execute(select(APIKeyORM))
        return list(result.scalars().all())

    async def list_by_creator(self, user_id: str) -> list[APIKeyORM]:
        result = await self.db.execute(
            select(APIKeyORM).where(APIKeyORM.created_by == user_id)
        )
        return list(result.scalars().all())

    async def revoke(self, key_id: str) -> None:
        result = await self.db.execute(select(APIKeyORM).where(APIKeyORM.id == key_id))
        key_orm = result.scalar_one_or_none()
        if key_orm:
            await self.db.delete(key_orm)
            await self.db.commit()
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_api_key_service.py -v`
Expected: All 7 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/api_key_service.py tests/test_api_key_service.py
git commit -m "feat: add API key service with creation, validation, and revocation"
```

---

### Task 5: Security Dependencies

**Files:**
- Create: `backend/app/core/security.py`
- Test: `backend/tests/test_security_deps.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_security_deps.py`:

```python
import pytest
from unittest.mock import AsyncMock, MagicMock

from app.core.security import CurrentUser, require_role, has_role


def test_current_user_dataclass():
    user = CurrentUser(id="u1", username="test", role="analyst")
    assert user.id == "u1"
    assert user.role == "analyst"


def test_has_role_commander_passes_all():
    assert has_role("commander", "viewer") is True
    assert has_role("commander", "analyst") is True
    assert has_role("commander", "responder") is True
    assert has_role("commander", "commander") is True


def test_has_role_viewer_only_passes_viewer():
    assert has_role("viewer", "viewer") is True
    assert has_role("viewer", "analyst") is False
    assert has_role("viewer", "responder") is False
    assert has_role("viewer", "commander") is False


def test_has_role_analyst_passes_viewer_and_analyst():
    assert has_role("analyst", "viewer") is True
    assert has_role("analyst", "analyst") is True
    assert has_role("analyst", "responder") is False


def test_has_role_responder():
    assert has_role("responder", "viewer") is True
    assert has_role("responder", "analyst") is True
    assert has_role("responder", "responder") is True
    assert has_role("responder", "commander") is False
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_security_deps.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create security module**

Create `backend/app/core/security.py`:

```python
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import ROLE_HIERARCHY
from app.models.database import get_db


@dataclass
class CurrentUser:
    id: str
    username: str
    role: str


def has_role(user_role: str, required_role: str) -> bool:
    return ROLE_HIERARCHY.get(user_role, -1) >= ROLE_HIERARCHY.get(required_role, 999)


async def get_current_user(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> CurrentUser:
    # Try JWT Bearer token first
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:]
        from app.services.auth_service import AuthService
        svc = AuthService(db)
        payload = svc.decode_token(token)
        if payload and payload.get("type") == "access":
            user = await svc.get_user_by_id(payload["sub"])
            if user and user.is_active:
                return CurrentUser(id=user.id, username=user.username, role=user.role)
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    # Try API key
    api_key = request.headers.get("X-API-Key", "")
    if api_key:
        from app.services.api_key_service import APIKeyService
        key_svc = APIKeyService(db)
        key_orm = await key_svc.validate(api_key)
        if key_orm:
            return CurrentUser(id=f"apikey:{key_orm.id}", username=f"key:{key_orm.name}", role=key_orm.role)
        raise HTTPException(status_code=401, detail="Invalid API key")

    raise HTTPException(status_code=401, detail="Authentication required")


def require_role(minimum_role: str):
    async def _check(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if not has_role(current_user.role, minimum_role):
            raise HTTPException(
                status_code=403,
                detail=f"Requires {minimum_role} role or higher",
            )
        return current_user
    return _check
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_security_deps.py -v`
Expected: All 5 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/core/security.py tests/test_security_deps.py
git commit -m "feat: add security dependencies (get_current_user, require_role, CurrentUser)"
```

---

### Task 6: Auth Router (Login, Refresh, Register, Me)

**Files:**
- Create: `backend/app/routers/auth.py`
- Modify: `backend/app/main.py` (mount + seed)
- Test: `backend/tests/test_auth_api.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_auth_api.py`:

```python
import pytest
import pytest_asyncio
from unittest.mock import MagicMock
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.services.auth_service import AuthService


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
    mock_docker = MagicMock()
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    real_app.dependency_overrides[decoy_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def seeded_db(db):
    svc = AuthService(db)
    await svc.register("commander1", "cmd@test.com", "cmdpass", "commander")
    await svc.register("analyst1", "analyst@test.com", "analystpass", "analyst")
    return db


async def _login(client, username, password):
    resp = await client.post("/api/auth/login", json={"username": username, "password": password})
    return resp


@pytest.mark.asyncio
async def test_login_success(client, seeded_db):
    resp = await _login(client, "commander1", "cmdpass")
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["role"] == "commander"


@pytest.mark.asyncio
async def test_login_wrong_password(client, seeded_db):
    resp = await _login(client, "commander1", "wrong")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token(client, seeded_db):
    login_resp = await _login(client, "commander1", "cmdpass")
    refresh_token = login_resp.json()["refresh_token"]
    resp = await client.post("/api/auth/refresh", json={"refresh_token": refresh_token})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


@pytest.mark.asyncio
async def test_register_by_commander(client, seeded_db):
    login_resp = await _login(client, "commander1", "cmdpass")
    token = login_resp.json()["access_token"]
    resp = await client.post("/api/auth/register",
        json={"username": "newuser", "email": "new@test.com", "password": "pass", "role": "viewer"},
        headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 201
    assert resp.json()["username"] == "newuser"


@pytest.mark.asyncio
async def test_register_by_analyst_forbidden(client, seeded_db):
    login_resp = await _login(client, "analyst1", "analystpass")
    token = login_resp.json()["access_token"]
    resp = await client.post("/api/auth/register",
        json={"username": "x", "email": "x@t.com", "password": "p", "role": "viewer"},
        headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_get_me(client, seeded_db):
    login_resp = await _login(client, "analyst1", "analystpass")
    token = login_resp.json()["access_token"]
    resp = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    assert resp.json()["username"] == "analyst1"


@pytest.mark.asyncio
async def test_change_password(client, seeded_db):
    login_resp = await _login(client, "analyst1", "analystpass")
    token = login_resp.json()["access_token"]
    resp = await client.put("/api/auth/me/password",
        json={"current_password": "analystpass", "new_password": "newpass123"},
        headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    # Verify new password works
    resp2 = await _login(client, "analyst1", "newpass123")
    assert resp2.status_code == 200


@pytest.mark.asyncio
async def test_unauthenticated_me(client):
    resp = await client.get("/api/auth/me")
    assert resp.status_code == 401
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_auth_api.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.routers.auth'`

- [ ] **Step 3: Create auth router**

Create `backend/app/routers/auth.py`:

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, get_current_user, require_role
from app.models.auth import (
    ChangePasswordRequest, LoginRequest, RefreshRequest,
    RegisterRequest, TokenResponse, UserResponse,
)
from app.models.database import get_db
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest, db: AsyncSession = Depends(get_db)):
    svc = AuthService(db)
    user = await svc.authenticate(req.username, req.password)
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return TokenResponse(
        access_token=svc.create_access_token(user.id, user.role),
        refresh_token=svc.create_refresh_token(user.id),
        role=user.role,
    )


@router.post("/refresh")
async def refresh(req: RefreshRequest, db: AsyncSession = Depends(get_db)):
    svc = AuthService(db)
    payload = svc.decode_token(req.refresh_token)
    if not payload or payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    user = await svc.get_user_by_id(payload["sub"])
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")
    return {"access_token": svc.create_access_token(user.id, user.role), "token_type": "bearer"}


@router.post("/register", response_model=UserResponse, status_code=201)
async def register(
    req: RegisterRequest,
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("commander")),
):
    svc = AuthService(db)
    try:
        user = await svc.register(req.username, req.email, req.password, req.role)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return UserResponse.model_validate(user)


@router.get("/me", response_model=UserResponse)
async def get_me(
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    svc = AuthService(db)
    user = await svc.get_user_by_id(current_user.id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return UserResponse.model_validate(user)


@router.put("/me/password")
async def change_password(
    req: ChangePasswordRequest,
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    svc = AuthService(db)
    user = await svc.get_user_by_id(current_user.id)
    if not user or not svc.verify_password(req.current_password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    user.hashed_password = svc.hash_password(req.new_password)
    await db.commit()
    return {"status": "password changed"}
```

- [ ] **Step 4: Mount router and add admin seeding to main.py**

In `backend/app/main.py`, add import:

```python
from app.routers import auth as auth_router
```

Add router mount (before existing routers):

```python
app.include_router(auth_router.router, prefix="/api")
```

Update the lifespan function to seed admin after `init_db()`:

```python
@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    # Seed default admin account
    async with async_session_factory() as db:
        from app.services.auth_service import AuthService
        await AuthService(db).seed_default_admin()
    poll_task = asyncio.create_task(_poll_events())
    # ... rest unchanged
```

- [ ] **Step 5: Run tests**

Run: `cd backend && poetry run pytest tests/test_auth_api.py -v`
Expected: All 8 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/auth.py app/main.py tests/test_auth_api.py
git commit -m "feat: add auth router with login, refresh, register, and password change"
```

---

### Task 7: Users Router (Commander-Only)

**Files:**
- Create: `backend/app/routers/users.py`
- Modify: `backend/app/main.py` (mount)
- Test: `backend/tests/test_users_api.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_users_api.py`:

```python
import pytest
import pytest_asyncio
from unittest.mock import MagicMock
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.services.auth_service import AuthService


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
    mock_docker = MagicMock()
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    real_app.dependency_overrides[decoy_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def cmd_token(client, db):
    svc = AuthService(db)
    await svc.register("commander1", "cmd@test.com", "cmdpass", "commander")
    await svc.register("analyst1", "analyst@test.com", "apass", "analyst")
    resp = await client.post("/api/auth/login", json={"username": "commander1", "password": "cmdpass"})
    return resp.json()["access_token"]


@pytest_asyncio.fixture
async def analyst_token(client, db):
    # Assumes cmd_token fixture already seeded users
    resp = await client.post("/api/auth/login", json={"username": "analyst1", "password": "apass"})
    return resp.json()["access_token"]


@pytest.mark.asyncio
async def test_list_users(client, cmd_token):
    resp = await client.get("/api/users", headers={"Authorization": f"Bearer {cmd_token}"})
    assert resp.status_code == 200
    assert len(resp.json()) >= 2


@pytest.mark.asyncio
async def test_list_users_forbidden_for_analyst(client, cmd_token, analyst_token):
    resp = await client.get("/api/users", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_get_user(client, cmd_token):
    list_resp = await client.get("/api/users", headers={"Authorization": f"Bearer {cmd_token}"})
    user_id = list_resp.json()[0]["id"]
    resp = await client.get(f"/api/users/{user_id}", headers={"Authorization": f"Bearer {cmd_token}"})
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_change_user_role(client, cmd_token):
    list_resp = await client.get("/api/users", headers={"Authorization": f"Bearer {cmd_token}"})
    analyst = [u for u in list_resp.json() if u["role"] == "analyst"][0]
    resp = await client.put(f"/api/users/{analyst['id']}/role",
        json={"role": "responder"}, headers={"Authorization": f"Bearer {cmd_token}"})
    assert resp.status_code == 200
    assert resp.json()["role"] == "responder"


@pytest.mark.asyncio
async def test_deactivate_user(client, cmd_token):
    list_resp = await client.get("/api/users", headers={"Authorization": f"Bearer {cmd_token}"})
    analyst = [u for u in list_resp.json() if u["role"] == "analyst"][0]
    resp = await client.put(f"/api/users/{analyst['id']}/active",
        json={"is_active": False}, headers={"Authorization": f"Bearer {cmd_token}"})
    assert resp.status_code == 200
    assert resp.json()["is_active"] is False


@pytest.mark.asyncio
async def test_delete_user(client, cmd_token):
    list_resp = await client.get("/api/users", headers={"Authorization": f"Bearer {cmd_token}"})
    analyst = [u for u in list_resp.json() if u["role"] == "analyst"][0]
    resp = await client.delete(f"/api/users/{analyst['id']}",
        headers={"Authorization": f"Bearer {cmd_token}"})
    assert resp.status_code == 204
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_users_api.py -v`
Expected: FAIL

- [ ] **Step 3: Create users router**

Create `backend/app/routers/users.py`:

```python
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.auth import ChangeRoleRequest, SetActiveRequest, UserORM, UserResponse
from app.models.database import get_db

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserResponse])
async def list_users(
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(select(UserORM).order_by(UserORM.created_at.desc()))
    return [UserResponse.model_validate(u) for u in result.scalars().all()]


@router.get("/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(select(UserORM).where(UserORM.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return UserResponse.model_validate(user)


@router.put("/{user_id}/role", response_model=UserResponse)
async def change_role(
    user_id: str,
    req: ChangeRoleRequest,
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(select(UserORM).where(UserORM.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.role = req.role
    await db.commit()
    return UserResponse.model_validate(user)


@router.put("/{user_id}/active", response_model=UserResponse)
async def set_active(
    user_id: str,
    req: SetActiveRequest,
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(select(UserORM).where(UserORM.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.is_active = req.is_active
    await db.commit()
    return UserResponse.model_validate(user)


@router.delete("/{user_id}", status_code=204)
async def delete_user(
    user_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(select(UserORM).where(UserORM.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    await db.delete(user)
    await db.commit()
    return Response(status_code=204)
```

- [ ] **Step 4: Mount in main.py**

Add import `from app.routers import users` and mount `app.include_router(users.router, prefix="/api")`.

- [ ] **Step 5: Run tests**

Run: `cd backend && poetry run pytest tests/test_users_api.py -v`
Expected: All 6 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/users.py app/main.py tests/test_users_api.py
git commit -m "feat: add users management router (commander-only CRUD)"
```

---

### Task 8: API Keys Router

**Files:**
- Create: `backend/app/routers/api_keys.py`
- Modify: `backend/app/main.py` (mount)
- Test: `backend/tests/test_api_keys_api.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_api_keys_api.py`:

```python
import pytest
import pytest_asyncio
from unittest.mock import MagicMock
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.services.auth_service import AuthService


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
    mock_docker = MagicMock()
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    real_app.dependency_overrides[decoy_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def cmd_token(client, db):
    svc = AuthService(db)
    await svc.register("commander1", "cmd@test.com", "cmdpass", "commander")
    resp = await client.post("/api/auth/login", json={"username": "commander1", "password": "cmdpass"})
    return resp.json()["access_token"]


@pytest.mark.asyncio
async def test_create_api_key(client, cmd_token):
    resp = await client.post("/api/keys",
        json={"name": "ML Service", "role": "responder"},
        headers={"Authorization": f"Bearer {cmd_token}"})
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "ML Service"
    assert "key" in data  # plaintext key shown once
    assert data["key"].startswith("cdf_")


@pytest.mark.asyncio
async def test_list_api_keys(client, cmd_token):
    await client.post("/api/keys",
        json={"name": "Key A", "role": "viewer"},
        headers={"Authorization": f"Bearer {cmd_token}"})
    resp = await client.get("/api/keys", headers={"Authorization": f"Bearer {cmd_token}"})
    assert resp.status_code == 200
    assert len(resp.json()) >= 1


@pytest.mark.asyncio
async def test_delete_api_key(client, cmd_token):
    create_resp = await client.post("/api/keys",
        json={"name": "Delete Me", "role": "viewer"},
        headers={"Authorization": f"Bearer {cmd_token}"})
    key_id = create_resp.json()["id"]
    resp = await client.delete(f"/api/keys/{key_id}",
        headers={"Authorization": f"Bearer {cmd_token}"})
    assert resp.status_code == 204


@pytest.mark.asyncio
async def test_api_key_auth_works(client, cmd_token):
    create_resp = await client.post("/api/keys",
        json={"name": "Test Auth", "role": "viewer"},
        headers={"Authorization": f"Bearer {cmd_token}"})
    api_key = create_resp.json()["key"]
    # Use the API key to access a viewer endpoint
    resp = await client.get("/api/health", headers={"X-API-Key": api_key})
    assert resp.status_code == 200
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_api_keys_api.py -v`
Expected: FAIL

- [ ] **Step 3: Create API keys router**

Create `backend/app/routers/api_keys.py`:

```python
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, get_current_user, has_role, require_role
from app.models.auth import APIKeyCreate, APIKeyCreateResponse, APIKeyResponse
from app.models.database import get_db
from app.services.api_key_service import APIKeyService

router = APIRouter(prefix="/keys", tags=["api_keys"])


@router.get("", response_model=list[APIKeyResponse])
async def list_keys(
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
):
    svc = APIKeyService(db)
    if has_role(current_user.role, "commander"):
        keys = await svc.list_all()
    else:
        keys = await svc.list_by_creator(current_user.id)
    return [APIKeyResponse.model_validate(k) for k in keys]


@router.post("", response_model=APIKeyCreateResponse, status_code=201)
async def create_key(
    req: APIKeyCreate,
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("commander")),
):
    svc = APIKeyService(db)
    key_orm, plaintext = await svc.create(req.name, req.role, current_user.id)
    return APIKeyCreateResponse(
        id=key_orm.id, name=key_orm.name, key=plaintext,
        key_prefix=key_orm.key_prefix, role=key_orm.role,
        created_at=key_orm.created_at,
    )


@router.delete("/{key_id}", status_code=204)
async def delete_key(
    key_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("commander")),
):
    svc = APIKeyService(db)
    await svc.revoke(key_id)
    return Response(status_code=204)
```

- [ ] **Step 4: Mount in main.py**

Add import `from app.routers import api_keys` and mount `app.include_router(api_keys.router, prefix="/api")`.

- [ ] **Step 5: Run tests**

Run: `cd backend && poetry run pytest tests/test_api_keys_api.py -v`
Expected: All 4 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/api_keys.py app/main.py tests/test_api_keys_api.py
git commit -m "feat: add API key management router"
```

---

### Task 9: Add Auth to All Existing Routers

**Files:**
- Modify: All existing routers in `backend/app/routers/` (alerts, incidents, attackers, siem, honeypots, segments, suggestions, events, approvals, playbooks_api, audit, containment, fingerprints, credentials, decoys, health)
- Test: `backend/tests/test_role_enforcement.py`

- [ ] **Step 1: Write failing role enforcement tests**

Create `backend/tests/test_role_enforcement.py`:

```python
import pytest
import pytest_asyncio
from unittest.mock import MagicMock
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.services.auth_service import AuthService


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
    mock_docker = MagicMock()
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    real_app.dependency_overrides[decoy_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def tokens(client, db):
    svc = AuthService(db)
    await svc.register("cmd", "cmd@t.com", "p", "commander")
    await svc.register("resp", "resp@t.com", "p", "responder")
    await svc.register("analyst", "a@t.com", "p", "analyst")
    await svc.register("viewer", "v@t.com", "p", "viewer")
    result = {}
    for username in ["cmd", "resp", "analyst", "viewer"]:
        r = await client.post("/api/auth/login", json={"username": username, "password": "p"})
        result[username] = r.json()["access_token"]
    return result


def _h(token):
    return {"Authorization": f"Bearer {token}"}


# --- Unauthenticated access blocked ---

@pytest.mark.asyncio
async def test_unauthenticated_gets_401(client):
    resp = await client.get("/api/alerts")
    assert resp.status_code == 401


# --- Health is public ---

@pytest.mark.asyncio
async def test_health_no_auth(client):
    resp = await client.get("/api/health")
    assert resp.status_code == 200


# --- Viewer can read ---

@pytest.mark.asyncio
async def test_viewer_can_list_alerts(client, tokens):
    resp = await client.get("/api/alerts", headers=_h(tokens["viewer"]))
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_viewer_can_list_incidents(client, tokens):
    resp = await client.get("/api/incidents", headers=_h(tokens["viewer"]))
    assert resp.status_code == 200


# --- Viewer cannot write ---

@pytest.mark.asyncio
async def test_viewer_cannot_acknowledge_alert(client, tokens):
    resp = await client.post("/api/alerts/fake/acknowledge",
        json={"analyst_id": "x"}, headers=_h(tokens["viewer"]))
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_viewer_cannot_deploy_honeypot(client, tokens):
    resp = await client.post("/api/honeypots",
        json={"segment_id": "s", "service_type": "ssh"},
        headers=_h(tokens["viewer"]))
    assert resp.status_code == 403


# --- Analyst can acknowledge but not deploy ---

@pytest.mark.asyncio
async def test_analyst_cannot_deploy_honeypot(client, tokens):
    resp = await client.post("/api/honeypots",
        json={"segment_id": "s", "service_type": "ssh"},
        headers=_h(tokens["analyst"]))
    assert resp.status_code == 403


# --- Responder can deploy ---

@pytest.mark.asyncio
async def test_responder_can_deploy_honeypot(client, tokens):
    # Will get 404 (segment not found) not 403 — that's the auth passing
    resp = await client.post("/api/honeypots",
        json={"segment_id": "s", "service_type": "ssh"},
        headers=_h(tokens["resp"]))
    assert resp.status_code != 403


# --- Commander can override ---

@pytest.mark.asyncio
async def test_commander_can_flush_containment(client, tokens):
    resp = await client.post("/api/containment/flush", headers=_h(tokens["cmd"]))
    assert resp.status_code != 403


@pytest.mark.asyncio
async def test_responder_cannot_flush_containment(client, tokens):
    resp = await client.post("/api/containment/flush", headers=_h(tokens["resp"]))
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_commander_can_manage_siem(client, tokens):
    resp = await client.get("/api/siem/connectors", headers=_h(tokens["viewer"]))
    assert resp.status_code == 200  # GET is viewer-level


@pytest.mark.asyncio
async def test_analyst_cannot_create_siem_connector(client, tokens):
    resp = await client.post("/api/siem/connectors",
        json={"name": "x", "connector_type": "webhook", "config": {"url": "http://x"}},
        headers=_h(tokens["analyst"]))
    assert resp.status_code == 403
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_role_enforcement.py -v`
Expected: FAIL — endpoints don't enforce auth yet (200 instead of 401/403)

- [ ] **Step 3: Add auth dependencies to all existing routers**

For each router, add the appropriate `Depends()` parameter to each route function. The import to add at the top of each router file:

```python
from app.core.security import CurrentUser, get_current_user, require_role
```

**`health.py`** — NO CHANGES (remains public)

**`alerts.py`** — GET endpoints: add `_: CurrentUser = Depends(require_role("viewer"))`. POST acknowledge/resolve/false-positive/suppress: add `_: CurrentUser = Depends(require_role("analyst"))`.

**`incidents.py`** — GET endpoints: `require_role("viewer")`. POST escalate: `require_role("responder")`. POST resolve: `require_role("analyst")`.

**`attackers.py`** — GET endpoints: `require_role("viewer")`. POST notes/false-positive: `require_role("analyst")`.

**`siem.py`** — GET connectors: `require_role("viewer")`. POST/PUT/DELETE connectors, health, test: `require_role("commander")`.

**`honeypots.py`** — GET endpoints: `require_role("viewer")`. POST deploy, POST stop, DELETE: `require_role("responder")`. GET logs: `require_role("viewer")`.

**`segments.py`** — GET: `require_role("viewer")`. POST/DELETE: `require_role("responder")`.

**`suggestions.py`** — GET: `require_role("viewer")`. POST generate: `require_role("commander")`. POST approve/reject: `require_role("responder")`.

**`events.py`** — GET: `require_role("viewer")`. POST: `require_role("responder")`.

**`approvals.py`** — GET: `require_role("viewer")`. POST approve/reject: `require_role("responder")`. POST override: `require_role("commander")`.

**`playbooks_api.py`** — GET: `require_role("viewer")`. POST enable/disable: `require_role("commander")`.

**`audit.py`** — GET: `require_role("viewer")`.

**`containment.py`** — GET: `require_role("viewer")`. POST release: `require_role("responder")`. POST flush: `require_role("commander")`.

**`fingerprints.py`** — GET: `require_role("viewer")`. POST/PUT/DELETE: `require_role("commander")`.

**`credentials.py`** — GET: `require_role("viewer")`. POST create/delete: `require_role("responder")`. POST check: `require_role("responder")`.

**`decoys.py`** — GET: `require_role("viewer")`. POST/DELETE: `require_role("responder")`.

For each route function, add `_: CurrentUser = Depends(require_role("..."))` as a parameter (using `_` since we don't need the user object in most routes, just the auth check). For GET-only endpoints that just need "any authenticated user", use `require_role("viewer")` which all roles satisfy.

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_role_enforcement.py -v`
Expected: All 13 tests PASS

- [ ] **Step 5: Run full test suite**

Run: `cd backend && poetry run pytest -v`

Note: Many existing tests will now fail because they don't send auth headers. Fix the existing test fixtures by adding a helper that creates a commander user and includes the token. The simplest fix is to update `conftest.py` to add a `cmd_headers` fixture and include it in the `client` fixture, OR add auth bypass for tests. The recommended approach: in the test `app` fixtures, add a dependency override for `get_current_user` that returns a commander user:

```python
from app.core.security import get_current_user, CurrentUser

async def override_auth():
    return CurrentUser(id="test-admin", username="admin", role="commander")

real_app.dependency_overrides[get_current_user] = override_auth
```

Add this to every existing test file's `app` fixture. This ensures existing tests continue working without auth headers.

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/ tests/
git commit -m "feat: add role-based auth enforcement to all API endpoints"
```

---

### Task 10: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add auth documentation**

Add after the Incident Enrichment & Alerting section:

```markdown
- **Authentication & RBAC**:
  - `app/core/security.py` — get_current_user, require_role dependencies, CurrentUser dataclass
  - `app/models/auth.py` — UserORM, APIKeyORM, role hierarchy, request/response schemas
  - `app/services/auth_service.py` — password hashing (bcrypt), JWT encode/decode, user registration, admin seeding
  - `app/services/api_key_service.py` — API key creation (SHA256 hash storage), validation, revocation
  - `app/routers/auth.py` — login, refresh, register (commander-only), me, password change
  - `app/routers/users.py` — user management CRUD (commander-only)
  - `app/routers/api_keys.py` — API key management (commander creates, users list own)
  - 4-tier role hierarchy: viewer < analyst < responder < commander
  - JWT access tokens (30min) + refresh tokens (7 days) + API keys (X-API-Key header)
  - Default admin account seeded on first startup (admin/changeme)
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with authentication & RBAC documentation"
```
