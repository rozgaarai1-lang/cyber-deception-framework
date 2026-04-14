# Multi-Tenancy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add row-level multi-tenancy with a TenantDB scoped session wrapper that automatically enforces tenant isolation across all existing models and routes.

**Architecture:** TenantORM holds tenant identity. All operational ORM models get a `tenant_id` column. TenantDB wraps AsyncSession to auto-filter selects and auto-set tenant_id on inserts. Existing routes swap `get_db` for `get_tenant_db` — no query changes needed. Superadmin role (tenant_id=None) bypasses scoping.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, Pydantic v2

---

## File Structure

```
backend/app/
  models/
    tenant.py                    # TenantORM + Pydantic schemas
    auth.py                      # (modify) Add tenant_id to UserORM, APIKeyORM, superadmin role
  core/
    tenant_db.py                 # TenantDB scoped session wrapper + get_tenant_db dependency
    security.py                  # (modify) Add tenant_id to CurrentUser, require_superadmin
    config.py                    # (modify) Add tenant settings
  services/
    auth_service.py              # (modify) Include tenant_id in JWT, seed default tenant
  routers/
    tenants.py                   # Tenant CRUD API (superadmin only)
    [23 existing routers]        # (modify) Swap get_db → get_tenant_db
backend/tests/
  test_tenant_models.py          # Tenant model tests
  test_tenant_db.py              # TenantDB scoping tests
  test_tenants_api.py            # Tenant CRUD API tests
  test_tenant_isolation.py       # Cross-tenant isolation verification
```

---

### Task 1: Tenant Model and Config

**Files:**
- Create: `backend/app/models/tenant.py`
- Modify: `backend/app/core/config.py`
- Test: `backend/tests/test_tenant_models.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_tenant_models.py`:

```python
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.tenant import TenantORM, TenantResponse, TenantCreate, SeedAdminRequest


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
async def test_tenant_crud(db):
    tenant = TenantORM(
        id=str(uuid.uuid4()), name="Acme Corp",
        slug="acme-corp", enabled=True,
        created_at=datetime.now(timezone.utc),
    )
    db.add(tenant)
    await db.commit()
    result = await db.execute(select(TenantORM).where(TenantORM.slug == "acme-corp"))
    fetched = result.scalar_one()
    assert fetched.name == "Acme Corp"
    assert fetched.enabled is True


@pytest.mark.asyncio
async def test_tenant_unique_slug(db):
    t1 = TenantORM(id=str(uuid.uuid4()), name="A", slug="same", enabled=True, created_at=datetime.now(timezone.utc))
    db.add(t1)
    await db.commit()
    t2 = TenantORM(id=str(uuid.uuid4()), name="B", slug="same", enabled=True, created_at=datetime.now(timezone.utc))
    db.add(t2)
    with pytest.raises(Exception):
        await db.commit()


def test_tenant_response():
    resp = TenantResponse.model_validate({
        "id": "t1", "name": "Acme", "slug": "acme",
        "enabled": True, "created_at": datetime.now(timezone.utc),
    })
    assert resp.slug == "acme"


def test_tenant_create():
    req = TenantCreate(name="Acme Corp", slug="acme-corp")
    assert req.slug == "acme-corp"


def test_seed_admin_request():
    req = SeedAdminRequest(username="admin", email="admin@acme.com", password="secret")
    assert req.username == "admin"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_tenant_models.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.models.tenant'`

- [ ] **Step 3: Add config settings**

In `backend/app/core/config.py`, add before `class Config`:

```python
    # Multi-tenancy
    default_tenant_name: str = "Default"
    default_tenant_slug: str = "default"
```

- [ ] **Step 4: Create tenant model**

Create `backend/app/models/tenant.py`:

```python
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase
from sqlalchemy import Boolean, Column, DateTime, String

from app.models.database import Base


class TenantORM(Base):
    __tablename__ = "tenants"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, unique=True, nullable=False)
    slug = Column(String, unique=True, nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class TenantResponse(PydanticBase):
    id: str
    name: str
    slug: str
    enabled: bool
    created_at: datetime
    model_config = {"from_attributes": True}


class TenantCreate(PydanticBase):
    name: str
    slug: str


class TenantUpdate(PydanticBase):
    name: str | None = None
    enabled: bool | None = None


class SeedAdminRequest(PydanticBase):
    username: str
    email: str
    password: str
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_tenant_models.py -v`
Expected: All 5 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/models/tenant.py app/core/config.py tests/test_tenant_models.py
git commit -m "feat: add tenant model with slug-based identification"
```

---

### Task 2: Auth System — Add tenant_id and superadmin role

**Files:**
- Modify: `backend/app/models/auth.py`
- Modify: `backend/app/core/security.py`
- Modify: `backend/app/services/auth_service.py`
- Test: `backend/tests/test_tenant_auth.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_tenant_auth.py`:

```python
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.auth import UserORM, APIKeyORM, ROLE_HIERARCHY, VALID_ROLES
from app.models.tenant import TenantORM
from app.core.security import CurrentUser, has_role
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


def test_superadmin_in_role_hierarchy():
    assert "superadmin" in ROLE_HIERARCHY
    assert ROLE_HIERARCHY["superadmin"] > ROLE_HIERARCHY["commander"]


def test_superadmin_in_valid_roles():
    assert "superadmin" in VALID_ROLES


def test_has_role_superadmin_above_commander():
    assert has_role("superadmin", "commander") is True
    assert has_role("superadmin", "superadmin") is True
    assert has_role("commander", "superadmin") is False


def test_current_user_has_tenant_id():
    user = CurrentUser(id="u1", username="test", role="analyst", tenant_id="t1")
    assert user.tenant_id == "t1"


def test_current_user_superadmin_no_tenant():
    user = CurrentUser(id="u1", username="admin", role="superadmin", tenant_id=None)
    assert user.tenant_id is None


@pytest.mark.asyncio
async def test_user_orm_has_tenant_id(db):
    user = UserORM(
        id=str(uuid.uuid4()), username="test", email="test@test.com",
        hashed_password="hash", role="analyst", is_active=True,
        tenant_id="tenant-1", created_at=datetime.now(timezone.utc),
    )
    db.add(user)
    await db.commit()
    result = await db.execute(select(UserORM).where(UserORM.tenant_id == "tenant-1"))
    assert result.scalar_one().username == "test"


@pytest.mark.asyncio
async def test_api_key_orm_has_tenant_id(db):
    key = APIKeyORM(
        id=str(uuid.uuid4()), name="test-key", key_hash="h", key_prefix="cdf_",
        role="viewer", is_active=True, created_by="u1",
        tenant_id="tenant-1", created_at=datetime.now(timezone.utc),
    )
    db.add(key)
    await db.commit()
    result = await db.execute(select(APIKeyORM).where(APIKeyORM.tenant_id == "tenant-1"))
    assert result.scalar_one().name == "test-key"


@pytest.mark.asyncio
async def test_jwt_contains_tenant_id(db):
    tenant = TenantORM(id="t1", name="Test", slug="test", enabled=True, created_at=datetime.now(timezone.utc))
    db.add(tenant)
    await db.commit()

    svc = AuthService(db)
    token = svc.create_access_token("user-1", "analyst", tenant_id="t1")
    payload = svc.decode_token(token)
    assert payload["tenant_id"] == "t1"


@pytest.mark.asyncio
async def test_jwt_superadmin_no_tenant(db):
    svc = AuthService(db)
    token = svc.create_access_token("admin-1", "superadmin", tenant_id=None)
    payload = svc.decode_token(token)
    assert payload.get("tenant_id") is None


@pytest.mark.asyncio
async def test_seed_default_admin_creates_tenant_and_superadmin(db):
    svc = AuthService(db)
    await svc.seed_default_admin()

    # Should have created a default tenant
    result = await db.execute(select(TenantORM).where(TenantORM.slug == "default"))
    tenant = result.scalar_one()
    assert tenant.name == "Default"

    # Admin should be superadmin with no tenant_id
    result = await db.execute(select(UserORM).where(UserORM.username == "admin"))
    admin = result.scalar_one()
    assert admin.role == "superadmin"
    assert admin.tenant_id is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_tenant_auth.py -v`
Expected: FAIL — CurrentUser missing tenant_id, superadmin not in ROLE_HIERARCHY

- [ ] **Step 3: Update auth models**

In `backend/app/models/auth.py`, make these changes:

Change the role constants:
```python
VALID_ROLES = {"viewer", "analyst", "responder", "commander", "superadmin"}
ROLE_HIERARCHY = {"viewer": 0, "analyst": 1, "responder": 2, "commander": 3, "superadmin": 4}
```

Add `tenant_id` column to `UserORM` (after `last_login_at`):
```python
    tenant_id = Column(String, nullable=True)
```

Add `tenant_id` column to `APIKeyORM` (after `last_used_at`):
```python
    tenant_id = Column(String, nullable=True)
```

Add `tenant_id` field to `UserResponse` (after `last_login_at`):
```python
    tenant_id: str | None
```

- [ ] **Step 4: Update security module**

In `backend/app/core/security.py`, add `tenant_id` to `CurrentUser`:

```python
@dataclass
class CurrentUser:
    id: str
    username: str
    role: str
    tenant_id: str | None = None
```

Update `get_current_user` to include `tenant_id`:

In the JWT branch, change the return to:
```python
                return CurrentUser(id=user.id, username=user.username, role=user.role, tenant_id=user.tenant_id)
```

In the API key branch, change the return to:
```python
            return CurrentUser(id=f"apikey:{key_orm.id}", username=f"key:{key_orm.name}", role=key_orm.role, tenant_id=key_orm.tenant_id)
```

Add `require_superadmin` dependency after `require_role`:
```python
def require_superadmin():
    async def _check(current_user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if current_user.role != "superadmin":
            raise HTTPException(status_code=403, detail="Superadmin access required")
        return current_user
    return _check
```

- [ ] **Step 5: Update auth service**

In `backend/app/services/auth_service.py`:

Update `create_access_token` to accept and include `tenant_id`:
```python
    def create_access_token(self, user_id: str, role: str, tenant_id: str | None = None) -> str:
        expire = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_access_token_expire_minutes)
        payload = {"sub": user_id, "role": role, "type": "access", "exp": expire}
        if tenant_id:
            payload["tenant_id"] = tenant_id
        return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
```

Update `seed_default_admin` to create default tenant and superadmin:
```python
    async def seed_default_admin(self) -> None:
        from app.models.tenant import TenantORM
        # Seed default tenant if none exist
        result = await self.db.execute(select(TenantORM).limit(1))
        if result.scalar_one_or_none() is None:
            tenant = TenantORM(
                id=str(uuid.uuid4()), name=settings.default_tenant_name,
                slug=settings.default_tenant_slug, enabled=True,
                created_at=datetime.now(timezone.utc),
            )
            self.db.add(tenant)
            await self.db.commit()
            logger.info(f"Default tenant '{settings.default_tenant_slug}' created")

        # Seed superadmin if no users exist
        result = await self.db.execute(select(UserORM).limit(1))
        if result.scalar_one_or_none() is not None:
            return
        admin = UserORM(
            id=str(uuid.uuid4()), username=settings.default_admin_username,
            email="admin@cdf.local",
            hashed_password=self.hash_password(settings.default_admin_password),
            role="superadmin", is_active=True, tenant_id=None,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(admin)
        await self.db.commit()
        logger.warning("Default superadmin account created — change password immediately")
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_tenant_auth.py -v`
Expected: All 11 tests PASS

- [ ] **Step 7: Commit**

```bash
cd backend && git add app/models/auth.py app/core/security.py app/services/auth_service.py tests/test_tenant_auth.py
git commit -m "feat: add superadmin role, tenant_id to UserORM/APIKeyORM/JWT/CurrentUser"
```

---

### Task 3: TenantDB Scoped Session Wrapper

**Files:**
- Create: `backend/app/core/tenant_db.py`
- Test: `backend/tests/test_tenant_db.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_tenant_db.py`:

```python
import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AlertORM, AttackerProfileORM
from app.models.honeypot import SegmentORM, HoneypotORM, FingerprintProfileORM
from app.models.tenant import TenantORM
from app.core.tenant_db import TenantDB, TENANT_SCOPED_MODELS, TENANT_TIERED_MODELS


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
async def test_tenant_db_auto_sets_tenant_id_on_add(db):
    tdb = TenantDB(db, tenant_id="t1", scoped=True)
    seg = SegmentORM(id="seg-1", name="Test", subnet="10.0.0.0/24")
    tdb.add(seg)
    await tdb.commit()

    # Verify tenant_id was set
    result = await db.execute(select(SegmentORM).where(SegmentORM.id == "seg-1"))
    fetched = result.scalar_one()
    assert fetched.tenant_id == "t1"


@pytest.mark.asyncio
async def test_tenant_db_filters_select(db):
    # Insert segments for two tenants using raw session
    s1 = SegmentORM(id="seg-t1", name="T1 Seg", subnet="10.0.0.0/24", tenant_id="t1")
    s2 = SegmentORM(id="seg-t2", name="T2 Seg", subnet="10.0.1.0/24", tenant_id="t2")
    db.add(s1)
    db.add(s2)
    await db.commit()

    # TenantDB for t1 should only see t1's segment
    tdb = TenantDB(db, tenant_id="t1", scoped=True)
    result = await tdb.execute(select(SegmentORM))
    segments = list(result.scalars().all())
    assert len(segments) == 1
    assert segments[0].id == "seg-t1"


@pytest.mark.asyncio
async def test_tenant_db_superadmin_unscoped(db):
    s1 = SegmentORM(id="seg-t1", name="T1", subnet="10.0.0.0/24", tenant_id="t1")
    s2 = SegmentORM(id="seg-t2", name="T2", subnet="10.0.1.0/24", tenant_id="t2")
    db.add(s1)
    db.add(s2)
    await db.commit()

    # Superadmin (scoped=False) sees all
    tdb = TenantDB(db, tenant_id=None, scoped=False)
    result = await tdb.execute(select(SegmentORM))
    segments = list(result.scalars().all())
    assert len(segments) == 2


@pytest.mark.asyncio
async def test_tenant_db_tiered_model_sees_global_and_own(db):
    # Global fingerprint (tenant_id=None)
    fp_global = FingerprintProfileORM(
        id="fp-global", name="Global SSH", service_type="cowrie",
        os_name="Ubuntu", os_version="22.04",
        banner="OpenSSH_8.9", tenant_id=None,
    )
    # Tenant-owned fingerprint
    fp_t1 = FingerprintProfileORM(
        id="fp-t1", name="T1 SSH", service_type="cowrie",
        os_name="Ubuntu", os_version="22.04",
        banner="OpenSSH_9.0", tenant_id="t1",
    )
    # Another tenant's fingerprint
    fp_t2 = FingerprintProfileORM(
        id="fp-t2", name="T2 SSH", service_type="cowrie",
        os_name="Debian", os_version="12",
        banner="OpenSSH_9.1", tenant_id="t2",
    )
    db.add_all([fp_global, fp_t1, fp_t2])
    await db.commit()

    tdb = TenantDB(db, tenant_id="t1", scoped=True)
    result = await tdb.execute(select(FingerprintProfileORM))
    fps = list(result.scalars().all())
    ids = [f.id for f in fps]
    assert "fp-global" in ids  # sees global
    assert "fp-t1" in ids      # sees own
    assert "fp-t2" not in ids  # doesn't see other tenant


@pytest.mark.asyncio
async def test_tenant_db_delegates_commit(db):
    tdb = TenantDB(db, tenant_id="t1", scoped=True)
    seg = SegmentORM(id="seg-del", name="Delegate", subnet="10.0.0.0/24")
    tdb.add(seg)
    await tdb.commit()
    result = await db.execute(select(SegmentORM).where(SegmentORM.id == "seg-del"))
    assert result.scalar_one() is not None


@pytest.mark.asyncio
async def test_tenant_db_delegates_flush(db):
    tdb = TenantDB(db, tenant_id="t1", scoped=True)
    seg = SegmentORM(id="seg-fl", name="Flush", subnet="10.0.0.0/24")
    tdb.add(seg)
    await tdb.flush()
    assert seg.tenant_id == "t1"


def test_scoped_models_registry():
    assert SegmentORM in TENANT_SCOPED_MODELS
    assert AlertORM in TENANT_SCOPED_MODELS
    assert HoneypotORM in TENANT_SCOPED_MODELS


def test_tiered_models_registry():
    assert FingerprintProfileORM in TENANT_TIERED_MODELS
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_tenant_db.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.core.tenant_db'`

- [ ] **Step 3: Add tenant_id columns to all scoped models**

This is a batch edit across multiple model files. Add `tenant_id = Column(String, nullable=True)` to each model:

**`backend/app/models/honeypot.py`** — add to: SegmentORM, HoneypotORM, CredentialBaitORM, DecoyServiceORM, DeploymentSuggestionORM, HoneypotLogEntryORM. Add nullable tenant_id to: FingerprintProfileORM.

**`backend/app/models/response.py`** — add to: EventORM, ApprovalRequestORM, AuditLogORM.

**`backend/app/models/containment.py`** — add to: ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM.

**`backend/app/models/enrichment.py`** — add to: AttackerProfileORM, AttackerSessionORM, AlertORM, IncidentORM, SIEMConnectorConfigORM.

**`backend/app/models/campaign.py`** — add to: DeceptionCampaignORM.

**`backend/app/models/forensics.py`** — add to: ForensicArtifactORM.

**`backend/app/models/hardening.py`** — add nullable tenant_id to: HardeningProfileORM.

**`backend/app/models/simulation.py`** — add nullable tenant_id to: SimulationRunORM.

**`backend/app/models/vm_image.py`** — add nullable tenant_id to: VMImageORM.

For each model, add the line after the last existing column:
```python
    tenant_id = Column(String, nullable=True)
```

- [ ] **Step 4: Create TenantDB**

Create `backend/app/core/tenant_db.py`:

```python
"""Scoped database session that enforces tenant isolation automatically."""

from __future__ import annotations

from sqlalchemy import select as sa_select, or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import Select

from app.models.honeypot import (
    SegmentORM, HoneypotORM, CredentialBaitORM, DecoyServiceORM,
    DeploymentSuggestionORM, FingerprintProfileORM, HoneypotLogEntryORM,
)
from app.models.response import EventORM, ApprovalRequestORM, AuditLogORM
from app.models.containment import ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM
from app.models.enrichment import (
    AttackerProfileORM, AttackerSessionORM, AlertORM, IncidentORM, SIEMConnectorConfigORM,
)
from app.models.campaign import DeceptionCampaignORM
from app.models.forensics import ForensicArtifactORM
from app.models.hardening import HardeningProfileORM
from app.models.simulation import SimulationRunORM
from app.models.vm_image import VMImageORM


TENANT_SCOPED_MODELS = {
    SegmentORM, HoneypotORM, CredentialBaitORM, DecoyServiceORM,
    DeploymentSuggestionORM, HoneypotLogEntryORM,
    EventORM, ApprovalRequestORM, AuditLogORM,
    ContainmentRecordORM, FirewallRuleORM, SinkholeEntryORM,
    AttackerProfileORM, AttackerSessionORM, AlertORM, IncidentORM, SIEMConnectorConfigORM,
    DeceptionCampaignORM, ForensicArtifactORM,
}

TENANT_TIERED_MODELS = {
    FingerprintProfileORM, HardeningProfileORM, SimulationRunORM, VMImageORM,
}

ALL_TENANT_MODELS = TENANT_SCOPED_MODELS | TENANT_TIERED_MODELS


def _get_model_from_statement(stmt) -> type | None:
    """Extract the primary ORM model from a SQLAlchemy select statement."""
    if not isinstance(stmt, Select):
        return None
    for col in stmt.columns_clause_froms:
        mapper = getattr(col, "entity_namespace", None)
        if mapper and hasattr(mapper, "__tablename__"):
            return type(mapper) if not isinstance(mapper, type) else mapper
    # Fallback: check froms
    for frm in stmt.froms:
        entity = getattr(frm, "entity_namespace", None)
        if entity and isinstance(entity, type) and hasattr(entity, "__tablename__"):
            return entity
    return None


class TenantDB:
    """Wraps AsyncSession with automatic tenant scoping."""

    def __init__(self, session: AsyncSession, tenant_id: str | None, scoped: bool = True):
        self._session = session
        self.tenant_id = tenant_id
        self.scoped = scoped

    def add(self, instance, _warn=True):
        model_cls = type(instance)
        if self.scoped and self.tenant_id and model_cls in ALL_TENANT_MODELS:
            if not getattr(instance, "tenant_id", None):
                instance.tenant_id = self.tenant_id
        self._session.add(instance, _warn=_warn)

    async def execute(self, stmt, *args, **kwargs):
        if self.scoped and self.tenant_id and isinstance(stmt, Select):
            model = _get_model_from_statement(stmt)
            if model and model in TENANT_SCOPED_MODELS:
                stmt = stmt.where(model.tenant_id == self.tenant_id)
            elif model and model in TENANT_TIERED_MODELS:
                stmt = stmt.where(
                    or_(model.tenant_id == self.tenant_id, model.tenant_id == None)
                )
        return await self._session.execute(stmt, *args, **kwargs)

    async def commit(self):
        await self._session.commit()

    async def flush(self, objects=None):
        await self._session.flush(objects)

    async def refresh(self, instance, attribute_names=None, with_for_update=None):
        await self._session.refresh(instance, attribute_names, with_for_update)

    async def delete(self, instance):
        await self._session.delete(instance)

    async def get(self, entity, ident, **kwargs):
        return await self._session.get(entity, ident, **kwargs)

    def __getattr__(self, name):
        return getattr(self._session, name)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_tenant_db.py -v`
Expected: All 9 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/core/tenant_db.py app/models/honeypot.py app/models/response.py app/models/containment.py app/models/enrichment.py app/models/campaign.py app/models/forensics.py app/models/hardening.py app/models/simulation.py app/models/vm_image.py tests/test_tenant_db.py
git commit -m "feat: add TenantDB scoped session with auto-filter and tenant_id columns on all models"
```

---

### Task 4: get_tenant_db Dependency and Tenants API Router

**Files:**
- Modify: `backend/app/core/tenant_db.py` (add get_tenant_db dependency)
- Create: `backend/app/routers/tenants.py`
- Modify: `backend/app/main.py` (mount tenants router)
- Test: `backend/tests/test_tenants_api.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_tenants_api.py`:

```python
import json
import uuid
from datetime import datetime, timezone
from unittest.mock import patch, AsyncMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.tenant import TenantORM
from app.models.auth import UserORM
from app.core.security import CurrentUser, get_current_user


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _superadmin():
    return CurrentUser(id="sa1", username="superadmin", role="superadmin", tenant_id=None)


def _tenant_user():
    return CurrentUser(id="u1", username="analyst", role="analyst", tenant_id="t1")


@pytest.fixture
def app_superadmin(db):
    from app.main import app as real_app
    async def override_db():
        yield db
    real_app.dependency_overrides[get_db] = override_db
    real_app.dependency_overrides[get_current_user] = lambda: _superadmin()
    yield real_app
    real_app.dependency_overrides.clear()


@pytest.fixture
def app_tenant_user(db):
    from app.main import app as real_app
    async def override_db():
        yield db
    real_app.dependency_overrides[get_db] = override_db
    real_app.dependency_overrides[get_current_user] = lambda: _tenant_user()
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def superadmin_client(app_superadmin):
    async with AsyncClient(transport=ASGITransport(app=app_superadmin), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def tenant_client(app_tenant_user):
    async with AsyncClient(transport=ASGITransport(app=app_tenant_user), base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_create_tenant(superadmin_client):
    resp = await superadmin_client.post("/api/tenants", json={"name": "Acme Corp", "slug": "acme"})
    assert resp.status_code == 201
    assert resp.json()["slug"] == "acme"


@pytest.mark.asyncio
async def test_list_tenants(superadmin_client, db):
    db.add(TenantORM(id="t1", name="A", slug="a", enabled=True, created_at=datetime.now(timezone.utc)))
    db.add(TenantORM(id="t2", name="B", slug="b", enabled=True, created_at=datetime.now(timezone.utc)))
    await db.commit()
    resp = await superadmin_client.get("/api/tenants")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_get_tenant(superadmin_client, db):
    db.add(TenantORM(id="t1", name="Acme", slug="acme", enabled=True, created_at=datetime.now(timezone.utc)))
    await db.commit()
    resp = await superadmin_client.get("/api/tenants/t1")
    assert resp.status_code == 200
    assert resp.json()["name"] == "Acme"


@pytest.mark.asyncio
async def test_update_tenant(superadmin_client, db):
    db.add(TenantORM(id="t1", name="Old", slug="old", enabled=True, created_at=datetime.now(timezone.utc)))
    await db.commit()
    resp = await superadmin_client.put("/api/tenants/t1", json={"name": "New Name"})
    assert resp.status_code == 200
    assert resp.json()["name"] == "New Name"


@pytest.mark.asyncio
async def test_disable_tenant(superadmin_client, db):
    db.add(TenantORM(id="t1", name="Active", slug="active", enabled=True, created_at=datetime.now(timezone.utc)))
    await db.commit()
    resp = await superadmin_client.delete("/api/tenants/t1")
    assert resp.status_code == 200
    assert resp.json()["enabled"] is False


@pytest.mark.asyncio
async def test_tenant_user_forbidden(tenant_client):
    resp = await tenant_client.get("/api/tenants")
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_seed_admin(superadmin_client, db):
    db.add(TenantORM(id="t1", name="Acme", slug="acme", enabled=True, created_at=datetime.now(timezone.utc)))
    await db.commit()
    resp = await superadmin_client.post("/api/tenants/t1/seed-admin", json={
        "username": "acme_admin", "email": "admin@acme.com", "password": "secret123",
    })
    assert resp.status_code == 201
    result = await db.execute(select(UserORM).where(UserORM.username == "acme_admin"))
    user = result.scalar_one()
    assert user.tenant_id == "t1"
    assert user.role == "commander"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_tenants_api.py -v`
Expected: FAIL — no tenants router

- [ ] **Step 3: Add get_tenant_db dependency**

Add to the bottom of `backend/app/core/tenant_db.py`:

```python
from fastapi import Depends
from app.models.database import get_db
from app.core.security import CurrentUser, get_current_user


async def get_tenant_db(
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> TenantDB:
    if user.tenant_id is None:
        return TenantDB(db, tenant_id=None, scoped=False)
    return TenantDB(db, tenant_id=user.tenant_id, scoped=True)
```

- [ ] **Step 4: Create tenants router**

Create `backend/app/routers/tenants.py`:

```python
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, get_current_user, require_superadmin
from app.models.database import get_db
from app.models.tenant import TenantORM, TenantResponse, TenantCreate, TenantUpdate, SeedAdminRequest
from app.models.auth import UserORM
from app.services.auth_service import AuthService

router = APIRouter(prefix="/tenants", tags=["tenants"])


@router.get("", response_model=list[TenantResponse])
async def list_tenants(
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_superadmin()),
):
    result = await db.execute(select(TenantORM).order_by(TenantORM.created_at.desc()))
    return [TenantResponse.model_validate(t) for t in result.scalars().all()]


@router.post("", response_model=TenantResponse, status_code=201)
async def create_tenant(
    req: TenantCreate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_superadmin()),
):
    tenant = TenantORM(
        id=str(uuid.uuid4()), name=req.name, slug=req.slug,
        enabled=True, created_at=datetime.now(timezone.utc),
    )
    db.add(tenant)
    await db.commit()
    return TenantResponse.model_validate(tenant)


@router.get("/{tenant_id}", response_model=TenantResponse)
async def get_tenant(
    tenant_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_superadmin()),
):
    result = await db.execute(select(TenantORM).where(TenantORM.id == tenant_id))
    tenant = result.scalar_one_or_none()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")
    return TenantResponse.model_validate(tenant)


@router.put("/{tenant_id}", response_model=TenantResponse)
async def update_tenant(
    tenant_id: str,
    req: TenantUpdate,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_superadmin()),
):
    result = await db.execute(select(TenantORM).where(TenantORM.id == tenant_id))
    tenant = result.scalar_one_or_none()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")
    if req.name is not None:
        tenant.name = req.name
    if req.enabled is not None:
        tenant.enabled = req.enabled
    await db.commit()
    return TenantResponse.model_validate(tenant)


@router.delete("/{tenant_id}", response_model=TenantResponse)
async def disable_tenant(
    tenant_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_superadmin()),
):
    result = await db.execute(select(TenantORM).where(TenantORM.id == tenant_id))
    tenant = result.scalar_one_or_none()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")
    tenant.enabled = False
    await db.commit()
    return TenantResponse.model_validate(tenant)


@router.post("/{tenant_id}/seed-admin", status_code=201)
async def seed_admin(
    tenant_id: str,
    req: SeedAdminRequest,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_superadmin()),
):
    result = await db.execute(select(TenantORM).where(TenantORM.id == tenant_id))
    tenant = result.scalar_one_or_none()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")

    svc = AuthService(db)
    user = await svc.register(req.username, req.email, req.password, "commander")
    user.tenant_id = tenant_id
    await db.commit()
    return {"id": user.id, "username": user.username, "tenant_id": tenant_id, "role": "commander"}
```

- [ ] **Step 5: Mount router in main.py**

In `backend/app/main.py`, add:

```python
from app.routers import tenants
```

And mount:

```python
app.include_router(tenants.router, prefix="/api")
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_tenants_api.py -v`
Expected: All 7 tests PASS

- [ ] **Step 7: Commit**

```bash
cd backend && git add app/core/tenant_db.py app/routers/tenants.py app/main.py tests/test_tenants_api.py
git commit -m "feat: add tenants API router and get_tenant_db dependency"
```

---

### Task 5: Migrate Existing Routers to get_tenant_db

**Files:**
- Modify: All 23 routers that use `get_db`
- Test: `backend/tests/test_tenant_isolation.py`

- [ ] **Step 1: Write failing isolation tests**

Create `backend/tests/test_tenant_isolation.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.honeypot import SegmentORM, HoneypotORM
from app.models.enrichment import AlertORM, AttackerProfileORM
from app.models.tenant import TenantORM
from app.core.tenant_db import TenantDB


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


async def _seed_two_tenants(db):
    """Seed data for two tenants and return their IDs."""
    db.add(TenantORM(id="t1", name="Tenant A", slug="a", enabled=True, created_at=datetime.now(timezone.utc)))
    db.add(TenantORM(id="t2", name="Tenant B", slug="b", enabled=True, created_at=datetime.now(timezone.utc)))

    # Tenant 1 data
    db.add(SegmentORM(id="seg-t1", name="T1 Network", subnet="10.0.0.0/24", tenant_id="t1"))
    db.add(AlertORM(
        id="alert-t1", title="T1 Alert", severity="high", status="open",
        source_event_ids=json.dumps([]), enrichment_data=json.dumps({}),
        correlation_rule="test", dedup_hash="h1",
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
        tenant_id="t1",
    ))
    db.add(AttackerProfileORM(
        id="atk-t1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.5,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False, tenant_id="t1",
    ))

    # Tenant 2 data
    db.add(SegmentORM(id="seg-t2", name="T2 Network", subnet="10.0.1.0/24", tenant_id="t2"))
    db.add(AlertORM(
        id="alert-t2", title="T2 Alert", severity="critical", status="open",
        source_event_ids=json.dumps([]), enrichment_data=json.dumps({}),
        correlation_rule="test", dedup_hash="h2",
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
        tenant_id="t2",
    ))
    db.add(AttackerProfileORM(
        id="atk-t2", ip_address="10.0.1.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.8,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=True, false_positive=False, tenant_id="t2",
    ))
    await db.commit()


@pytest.mark.asyncio
async def test_tenant_a_cannot_see_tenant_b_segments(db):
    await _seed_two_tenants(db)
    tdb = TenantDB(db, tenant_id="t1", scoped=True)
    result = await tdb.execute(select(SegmentORM))
    segments = list(result.scalars().all())
    assert len(segments) == 1
    assert segments[0].id == "seg-t1"


@pytest.mark.asyncio
async def test_tenant_b_cannot_see_tenant_a_alerts(db):
    await _seed_two_tenants(db)
    tdb = TenantDB(db, tenant_id="t2", scoped=True)
    result = await tdb.execute(select(AlertORM))
    alerts = list(result.scalars().all())
    assert len(alerts) == 1
    assert alerts[0].id == "alert-t2"


@pytest.mark.asyncio
async def test_tenant_a_cannot_see_tenant_b_attackers(db):
    await _seed_two_tenants(db)
    tdb = TenantDB(db, tenant_id="t1", scoped=True)
    result = await tdb.execute(select(AttackerProfileORM))
    profiles = list(result.scalars().all())
    assert len(profiles) == 1
    assert profiles[0].id == "atk-t1"


@pytest.mark.asyncio
async def test_superadmin_sees_all_segments(db):
    await _seed_two_tenants(db)
    tdb = TenantDB(db, tenant_id=None, scoped=False)
    result = await tdb.execute(select(SegmentORM))
    assert len(list(result.scalars().all())) == 2


@pytest.mark.asyncio
async def test_superadmin_sees_all_alerts(db):
    await _seed_two_tenants(db)
    tdb = TenantDB(db, tenant_id=None, scoped=False)
    result = await tdb.execute(select(AlertORM))
    assert len(list(result.scalars().all())) == 2


@pytest.mark.asyncio
async def test_insert_auto_scopes_to_tenant(db):
    await _seed_two_tenants(db)
    tdb = TenantDB(db, tenant_id="t1", scoped=True)
    seg = SegmentORM(id="seg-new", name="New", subnet="10.0.2.0/24")
    tdb.add(seg)
    await tdb.commit()

    # Verify it got tenant_id set
    result = await db.execute(select(SegmentORM).where(SegmentORM.id == "seg-new"))
    assert result.scalar_one().tenant_id == "t1"

    # Tenant 2 can't see it
    tdb2 = TenantDB(db, tenant_id="t2", scoped=True)
    result = await tdb2.execute(select(SegmentORM).where(SegmentORM.id == "seg-new"))
    assert result.scalar_one_or_none() is None
```

- [ ] **Step 2: Run isolation tests**

Run: `cd backend && poetry run pytest tests/test_tenant_isolation.py -v`
Expected: All 6 tests PASS (TenantDB already handles the scoping)

- [ ] **Step 3: Migrate routers to get_tenant_db**

For each of the following routers, make two changes:
1. Add import: `from app.core.tenant_db import get_tenant_db`
2. Replace `db: AsyncSession = Depends(get_db)` with `db = Depends(get_tenant_db)` in all endpoint function signatures

**Routers to migrate** (do NOT migrate `auth.py`, `health.py`, `tenants.py`, or `ws.py` — these need raw `get_db`):

`alerts.py`, `api_keys.py`, `approvals.py`, `attackers.py`, `audit.py`, `campaigns.py`, `containment.py`, `credentials.py`, `decoys.py`, `events.py`, `fingerprints.py`, `forensics.py`, `hardening.py`, `honeypots.py`, `incidents.py`, `playbooks_api.py`, `segments.py`, `siem.py`, `simulations.py`, `suggestions.py`, `users.py`, `vm_images.py`

That's 22 routers. For each file:
- Add `from app.core.tenant_db import get_tenant_db` to imports
- Find-and-replace `db: AsyncSession = Depends(get_db)` → `db = Depends(get_tenant_db)` in function signatures
- Remove unused `AsyncSession` import if no longer needed directly
- Keep `from app.models.database import get_db` import ONLY if it's still used elsewhere in the file

- [ ] **Step 4: Run isolation tests and full suite**

Run: `cd backend && poetry run pytest tests/test_tenant_isolation.py -v`
Expected: All 6 PASS

Run: `cd backend && poetry run pytest tests/test_tenant_db.py tests/test_tenant_models.py tests/test_tenant_auth.py tests/test_tenants_api.py tests/test_tenant_isolation.py -v`
Expected: All tenant tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/routers/ tests/test_tenant_isolation.py
git commit -m "feat: migrate 22 routers to TenantDB scoped session for tenant isolation"
```

---

### Task 6: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add multi-tenancy documentation**

Add after the Deception Orchestration section in `CLAUDE.md`:

```markdown
- **Multi-Tenancy**:
  - `app/models/tenant.py` — TenantORM with slug-based identification
  - `app/core/tenant_db.py` — TenantDB scoped session wrapper, get_tenant_db dependency
  - `app/core/security.py` — superadmin role, tenant_id on CurrentUser
  - `app/routers/tenants.py` — tenant CRUD API (superadmin only) + seed-admin
  - Row-level isolation: all operational models have `tenant_id` column
  - TenantDB auto-filters selects and auto-sets tenant_id on inserts
  - Tiered models (fingerprint profiles, hardening, VM images) support global + tenant-owned
  - 5-tier role hierarchy: viewer < analyst < responder < commander < superadmin
  - Default tenant and superadmin seeded on first startup
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with multi-tenancy documentation"
```
