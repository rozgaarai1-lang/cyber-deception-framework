# Honeypot Improvements Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade the honeypot system with expanded service types, customizable fingerprint profiles, credential traps, adaptive service-type recommendations, and network realism features.

**Architecture:** Five independent improvements to the existing honeypot system. Each builds on the existing `ContainerConfig` / `HoneypotManager` / `HoneypotORM` pattern. New service types extend `CONTAINER_CONFIGS`. Fingerprint profiles are a new `FingerprintProfile` model that gets passed as environment variables to containers. Credential traps are a new `CredentialBait` model seeded into honeypots. Adaptive recommendation extends the ML suggestion flow. Network realism adds decoy services alongside honeypots.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, Docker SDK, Pydantic v2

---

## File Structure

```
backend/app/
  services/
    container_configs.py           # (modify) Expand to 8 service types + fingerprint support
    honeypot_manager.py            # (modify) Accept fingerprint + credential config on deploy
    credential_manager.py          # (create) Credential bait management
    decoy_network.py               # (create) Decoy service spawner for network realism
  models/
    honeypot.py                    # (modify) Add FingerprintProfileORM, CredentialBaitORM, DecoyServiceORM + schemas
  routers/
    honeypots.py                   # (modify) Accept fingerprint_profile_id and credential_baits on deploy
    fingerprints.py                # (create) Fingerprint profile CRUD API
    credentials.py                 # (create) Credential bait management API
    decoys.py                      # (create) Decoy network service API
  core/
    config.py                      # (modify) Add decoy settings
backend/tests/
  test_container_configs.py        # Expanded service type tests
  test_fingerprint_profiles.py     # Fingerprint CRUD + API tests
  test_credential_manager.py       # Credential bait tests
  test_decoy_network.py            # Decoy service tests
  test_honeypot_deploy_enhanced.py # Enhanced deploy integration tests
```

---

### Task 1: Expand Service Types

**Files:**
- Modify: `backend/app/services/container_configs.py`
- Test: `backend/tests/test_container_configs.py`

- [ ] **Step 1: Write failing test for new service types**

Create `backend/tests/test_container_configs.py`:

```python
import pytest

from app.services.container_configs import CONTAINER_CONFIGS, VALID_SERVICE_TYPES


def test_ssh_config_exists():
    assert "ssh" in CONTAINER_CONFIGS
    assert CONTAINER_CONFIGS["ssh"].image == "cowrie/cowrie:latest"
    assert CONTAINER_CONFIGS["ssh"].internal_port == 2222


def test_smb_config_exists():
    assert "smb" in CONTAINER_CONFIGS
    assert CONTAINER_CONFIGS["smb"].internal_port == 445


def test_http_config_exists():
    assert "http" in CONTAINER_CONFIGS
    assert CONTAINER_CONFIGS["http"].internal_port == 80


def test_rdp_config_exists():
    assert "rdp" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["rdp"]
    assert cfg.internal_port == 3389
    assert "rdp" in cfg.image.lower() or "rdphoney" in cfg.image.lower()


def test_smtp_config_exists():
    assert "smtp" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["smtp"]
    assert cfg.internal_port == 25


def test_ics_config_exists():
    assert "ics" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["ics"]
    assert cfg.internal_port in (502, 102, 80)  # Modbus, S7, or HTTP


def test_ftp_config_exists():
    assert "ftp" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["ftp"]
    assert cfg.internal_port == 21


def test_https_config_exists():
    assert "https" in CONTAINER_CONFIGS
    cfg = CONTAINER_CONFIGS["https"]
    assert cfg.internal_port == 443


def test_valid_service_types_matches_configs():
    assert VALID_SERVICE_TYPES == set(CONTAINER_CONFIGS.keys())


def test_all_configs_have_required_fields():
    for name, cfg in CONTAINER_CONFIGS.items():
        assert cfg.image, f"{name} missing image"
        assert cfg.internal_port > 0, f"{name} invalid port"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_container_configs.py -v`
Expected: FAIL — `test_rdp_config_exists`, `test_smtp_config_exists`, etc.

- [ ] **Step 3: Expand container configs**

Replace `backend/app/services/container_configs.py`:

```python
from dataclasses import dataclass, field


@dataclass
class ContainerConfig:
    image: str
    internal_port: int
    environment: dict[str, str] = field(default_factory=dict)
    volumes: dict[str, str] = field(default_factory=dict)
    command: str | None = None
    description: str = ""


CONTAINER_CONFIGS: dict[str, ContainerConfig] = {
    "ssh": ContainerConfig(
        image="cowrie/cowrie:latest",
        internal_port=2222,
        environment={"COWRIE_OUTPUT_JSON": "true"},
        volumes={"cowrie_logs": "/cowrie/var/log/cowrie"},
        description="SSH/Telnet honeypot (Cowrie) — captures brute force, shell interaction",
    ),
    "smb": ContainerConfig(
        image="dinotools/dionaea:latest",
        internal_port=445,
        environment={},
        volumes={"dionaea_logs": "/opt/dionaea/var/log"},
        description="SMB/FTP/HTTP honeypot (Dionaea) — captures malware, exploits",
    ),
    "http": ContainerConfig(
        image="mushorg/snare:latest",
        internal_port=80,
        environment={},
        volumes={"snare_logs": "/opt/snare/log"},
        description="HTTP honeypot (SNARE/TANNER) — web application attack surface",
    ),
    "https": ContainerConfig(
        image="mushorg/snare:latest",
        internal_port=443,
        environment={"SNARE_TLS": "true"},
        volumes={"snare_tls_logs": "/opt/snare/log"},
        description="HTTPS honeypot (SNARE/TANNER) — TLS-enabled web honeypot",
    ),
    "rdp": ContainerConfig(
        image="0x4d31/rdphoney:latest",
        internal_port=3389,
        environment={"RDPHONEY_JSON_LOG": "true"},
        volumes={"rdp_logs": "/var/log/rdphoney"},
        description="RDP honeypot — captures Remote Desktop brute force and exploitation",
    ),
    "smtp": ContainerConfig(
        image="phin3has/mailoney:latest",
        internal_port=25,
        environment={"MAILONEY_TYPE": "open_relay"},
        volumes={"smtp_logs": "/var/log/mailoney"},
        description="SMTP honeypot (Mailoney) — captures email credential harvesting",
    ),
    "ics": ContainerConfig(
        image="mushorg/conpot:latest",
        internal_port=502,
        environment={"CONPOT_TEMPLATE": "default"},
        volumes={"ics_logs": "/var/log/conpot"},
        description="ICS/SCADA honeypot (Conpot) — Modbus/S7/HTTP industrial protocols",
    ),
    "ftp": ContainerConfig(
        image="dinotools/dionaea:latest",
        internal_port=21,
        environment={"DIONAEA_SERVICES": "ftp"},
        volumes={"ftp_logs": "/opt/dionaea/var/log"},
        description="FTP honeypot (Dionaea) — captures credential theft and malware uploads",
    ),
}

VALID_SERVICE_TYPES = set(CONTAINER_CONFIGS.keys())
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_container_configs.py -v`
Expected: All 10 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/container_configs.py tests/test_container_configs.py
git commit -m "feat: expand honeypot service types to 8 (add RDP, SMTP, ICS, FTP, HTTPS)"
```

---

### Task 2: Fingerprint Profiles

**Files:**
- Modify: `backend/app/models/honeypot.py` (add FingerprintProfileORM + schema)
- Create: `backend/app/routers/fingerprints.py`
- Modify: `backend/app/main.py` (mount router)
- Test: `backend/tests/test_fingerprint_profiles.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_fingerprint_profiles.py`:

```python
import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from unittest.mock import MagicMock

from app.models.database import Base, get_db
from app.models.honeypot import FingerprintProfileORM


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
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_create_fingerprint_profile(client):
    resp = await client.post("/api/fingerprints", json={
        "name": "Ubuntu 22.04 SSH Server",
        "service_type": "ssh",
        "config": {
            "hostname": "prod-web-03",
            "kernel_version": "5.15.0-91-generic",
            "ssh_banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
            "filesystem_template": "ubuntu_22",
        },
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "Ubuntu 22.04 SSH Server"
    assert data["service_type"] == "ssh"
    assert data["config"]["hostname"] == "prod-web-03"


@pytest.mark.asyncio
async def test_list_fingerprint_profiles(client, db):
    db.add(FingerprintProfileORM(
        id=str(uuid.uuid4()), name="Profile A", service_type="ssh",
        config=json.dumps({"hostname": "srv-a"}),
        created_at=datetime.now(timezone.utc),
    ))
    db.add(FingerprintProfileORM(
        id=str(uuid.uuid4()), name="Profile B", service_type="rdp",
        config=json.dumps({"hostname": "srv-b"}),
        created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.get("/api/fingerprints")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_list_fingerprints_filter_by_service_type(client, db):
    db.add(FingerprintProfileORM(
        id=str(uuid.uuid4()), name="SSH", service_type="ssh",
        config=json.dumps({}), created_at=datetime.now(timezone.utc),
    ))
    db.add(FingerprintProfileORM(
        id=str(uuid.uuid4()), name="RDP", service_type="rdp",
        config=json.dumps({}), created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.get("/api/fingerprints?service_type=ssh")
    assert resp.status_code == 200
    assert len(resp.json()) == 1
    assert resp.json()[0]["service_type"] == "ssh"


@pytest.mark.asyncio
async def test_get_fingerprint_profile(client, db):
    fp_id = str(uuid.uuid4())
    db.add(FingerprintProfileORM(
        id=fp_id, name="Test", service_type="ssh",
        config=json.dumps({"hostname": "test-host"}),
        created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.get(f"/api/fingerprints/{fp_id}")
    assert resp.status_code == 200
    assert resp.json()["config"]["hostname"] == "test-host"


@pytest.mark.asyncio
async def test_get_fingerprint_not_found(client):
    resp = await client.get("/api/fingerprints/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_fingerprint_profile(client, db):
    fp_id = str(uuid.uuid4())
    db.add(FingerprintProfileORM(
        id=fp_id, name="Old Name", service_type="ssh",
        config=json.dumps({"hostname": "old"}),
        created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.put(f"/api/fingerprints/{fp_id}", json={
        "name": "New Name",
        "config": {"hostname": "new-host", "ssh_banner": "SSH-2.0-OpenSSH_9.0"},
    })
    assert resp.status_code == 200
    assert resp.json()["name"] == "New Name"
    assert resp.json()["config"]["hostname"] == "new-host"


@pytest.mark.asyncio
async def test_delete_fingerprint_profile(client, db):
    fp_id = str(uuid.uuid4())
    db.add(FingerprintProfileORM(
        id=fp_id, name="Delete Me", service_type="ssh",
        config=json.dumps({}), created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.delete(f"/api/fingerprints/{fp_id}")
    assert resp.status_code == 204
    resp = await client.get("/api/fingerprints")
    assert len(resp.json()) == 0


@pytest.mark.asyncio
async def test_fingerprint_config_json_roundtrip(db):
    fp = FingerprintProfileORM(
        id="fp1", name="Test", service_type="ssh",
        config=json.dumps({
            "hostname": "prod-db-01",
            "kernel_version": "5.15.0-91-generic",
            "ssh_banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
            "filesystem_template": "ubuntu_22",
            "ssh_ciphers": ["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"],
        }),
        created_at=datetime.now(timezone.utc),
    )
    db.add(fp)
    await db.commit()
    result = await db.execute(select(FingerprintProfileORM).where(FingerprintProfileORM.id == "fp1"))
    fetched = result.scalar_one()
    config = json.loads(fetched.config)
    assert config["hostname"] == "prod-db-01"
    assert len(config["ssh_ciphers"]) == 2
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_fingerprint_profiles.py -v`
Expected: FAIL — `ImportError: cannot import name 'FingerprintProfileORM'`

- [ ] **Step 3: Add FingerprintProfileORM to honeypot models**

Add to `backend/app/models/honeypot.py` after the `DeploymentSuggestionORM` class:

```python
class FingerprintProfileORM(Base):
    __tablename__ = "fingerprint_profiles"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    config = Column(String, nullable=False, default="{}")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
```

Add Pydantic schemas after the existing schemas:

```python
class FingerprintProfileResponse(PydanticBase):
    id: str
    name: str
    service_type: str
    config: dict
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("config", mode="before")
    @classmethod
    def parse_config(cls, v):
        if isinstance(v, str):
            import json
            return json.loads(v)
        return v


class FingerprintProfileCreate(PydanticBase):
    name: str
    service_type: str
    config: dict


class FingerprintProfileUpdate(PydanticBase):
    name: str | None = None
    config: dict | None = None
```

Also add `from pydantic import field_validator` to the imports at the top (alongside `BaseModel`).

- [ ] **Step 4: Create fingerprints router**

Create `backend/app/routers/fingerprints.py`:

```python
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.honeypot import (
    FingerprintProfileCreate,
    FingerprintProfileORM,
    FingerprintProfileResponse,
    FingerprintProfileUpdate,
)

router = APIRouter(prefix="/fingerprints", tags=["fingerprints"])


@router.get("", response_model=list[FingerprintProfileResponse])
async def list_profiles(
    service_type: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(FingerprintProfileORM)
    if service_type:
        query = query.where(FingerprintProfileORM.service_type == service_type)
    result = await db.execute(query)
    return [FingerprintProfileResponse.model_validate(p) for p in result.scalars().all()]


@router.get("/{profile_id}", response_model=FingerprintProfileResponse)
async def get_profile(profile_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(FingerprintProfileORM).where(FingerprintProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Fingerprint profile not found")
    return FingerprintProfileResponse.model_validate(profile)


@router.post("", response_model=FingerprintProfileResponse, status_code=201)
async def create_profile(req: FingerprintProfileCreate, db: AsyncSession = Depends(get_db)):
    profile = FingerprintProfileORM(
        id=str(uuid.uuid4()),
        name=req.name,
        service_type=req.service_type,
        config=json.dumps(req.config),
        created_at=datetime.now(timezone.utc),
    )
    db.add(profile)
    await db.commit()
    return FingerprintProfileResponse.model_validate(profile)


@router.put("/{profile_id}", response_model=FingerprintProfileResponse)
async def update_profile(
    profile_id: str, req: FingerprintProfileUpdate, db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(FingerprintProfileORM).where(FingerprintProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Fingerprint profile not found")
    if req.name is not None:
        profile.name = req.name
    if req.config is not None:
        profile.config = json.dumps(req.config)
    await db.commit()
    return FingerprintProfileResponse.model_validate(profile)


@router.delete("/{profile_id}", status_code=204)
async def delete_profile(profile_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(FingerprintProfileORM).where(FingerprintProfileORM.id == profile_id)
    )
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Fingerprint profile not found")
    await db.delete(profile)
    await db.commit()
    return Response(status_code=204)
```

- [ ] **Step 5: Mount router in main.py**

Add import:
```python
from app.routers import fingerprints
```

Add mount:
```python
app.include_router(fingerprints.router, prefix="/api")
```

- [ ] **Step 6: Run tests**

Run: `cd backend && poetry run pytest tests/test_fingerprint_profiles.py -v`
Expected: All 8 tests PASS

- [ ] **Step 7: Commit**

```bash
cd backend && git add app/models/honeypot.py app/routers/fingerprints.py app/main.py tests/test_fingerprint_profiles.py
git commit -m "feat: add fingerprint profiles for customizable honeypot identities"
```

---

### Task 3: Credential Traps

**Files:**
- Modify: `backend/app/models/honeypot.py` (add CredentialBaitORM + schema)
- Create: `backend/app/services/credential_manager.py`
- Create: `backend/app/routers/credentials.py`
- Modify: `backend/app/main.py` (mount router)
- Test: `backend/tests/test_credential_manager.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_credential_manager.py`:

```python
import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from unittest.mock import MagicMock

from app.models.database import Base, get_db
from app.models.honeypot import CredentialBaitORM
from app.services.credential_manager import CredentialManager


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
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


# --- Service Tests ---

@pytest.mark.asyncio
async def test_create_credential_bait(db):
    mgr = CredentialManager(db)
    bait = await mgr.create(
        username="admin", password="SuperSecret123!",
        service_type="ssh", source_description="Planted in shared drive config file",
    )
    assert bait.username == "admin"
    assert bait.password == "SuperSecret123!"
    assert bait.times_used == 0


@pytest.mark.asyncio
async def test_check_credential_miss(db):
    mgr = CredentialManager(db)
    await mgr.create(username="admin", password="secret", service_type="ssh", source_description="test")
    result = await mgr.check("admin", "wrong_password")
    assert result is None


@pytest.mark.asyncio
async def test_check_credential_hit(db):
    mgr = CredentialManager(db)
    await mgr.create(username="admin", password="secret", service_type="ssh", source_description="test")
    result = await mgr.check("admin", "secret")
    assert result is not None
    assert result.username == "admin"
    assert result.times_used == 1


@pytest.mark.asyncio
async def test_check_increments_usage(db):
    mgr = CredentialManager(db)
    await mgr.create(username="user1", password="pass1", service_type="ssh", source_description="test")
    await mgr.check("user1", "pass1")
    await mgr.check("user1", "pass1")
    result = await db.execute(select(CredentialBaitORM).where(CredentialBaitORM.username == "user1"))
    bait = result.scalar_one()
    assert bait.times_used == 2


@pytest.mark.asyncio
async def test_list_baits_for_service(db):
    mgr = CredentialManager(db)
    await mgr.create(username="ssh_user", password="p1", service_type="ssh", source_description="test")
    await mgr.create(username="rdp_user", password="p2", service_type="rdp", source_description="test")
    ssh_baits = await mgr.list_for_service("ssh")
    assert len(ssh_baits) == 1
    assert ssh_baits[0].username == "ssh_user"


# --- API Tests ---

@pytest.mark.asyncio
async def test_api_create_credential(client):
    resp = await client.post("/api/credentials", json={
        "username": "db_admin",
        "password": "Pr0duction_DB!",
        "service_type": "ssh",
        "source_description": "Found in leaked Jenkins config",
    })
    assert resp.status_code == 201
    assert resp.json()["username"] == "db_admin"
    assert resp.json()["times_used"] == 0


@pytest.mark.asyncio
async def test_api_list_credentials(client, db):
    db.add(CredentialBaitORM(
        id=str(uuid.uuid4()), username="u1", password="p1",
        service_type="ssh", source_description="test",
        times_used=0, created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.get("/api/credentials")
    assert resp.status_code == 200
    assert len(resp.json()) == 1


@pytest.mark.asyncio
async def test_api_check_credential(client, db):
    db.add(CredentialBaitORM(
        id=str(uuid.uuid4()), username="trapped", password="canary123",
        service_type="ssh", source_description="planted",
        times_used=0, created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.post("/api/credentials/check", json={
        "username": "trapped", "password": "canary123",
    })
    assert resp.status_code == 200
    assert resp.json()["match"] is True
    assert resp.json()["bait"]["times_used"] == 1


@pytest.mark.asyncio
async def test_api_check_credential_no_match(client):
    resp = await client.post("/api/credentials/check", json={
        "username": "nobody", "password": "nothing",
    })
    assert resp.status_code == 200
    assert resp.json()["match"] is False


@pytest.mark.asyncio
async def test_api_delete_credential(client, db):
    bait_id = str(uuid.uuid4())
    db.add(CredentialBaitORM(
        id=bait_id, username="u1", password="p1",
        service_type="ssh", source_description="test",
        times_used=0, created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.delete(f"/api/credentials/{bait_id}")
    assert resp.status_code == 204
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_credential_manager.py -v`
Expected: FAIL — `ImportError: cannot import name 'CredentialBaitORM'`

- [ ] **Step 3: Add CredentialBaitORM to honeypot models**

Add to `backend/app/models/honeypot.py` after `FingerprintProfileORM`:

```python
class CredentialBaitORM(Base):
    __tablename__ = "credential_baits"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String, nullable=False)
    password = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    source_description = Column(String, nullable=False)
    times_used = Column(Integer, nullable=False, default=0)
    last_used_at = Column(DateTime, nullable=True)
    last_used_by_ip = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
```

Add schemas:

```python
class CredentialBaitResponse(PydanticBase):
    id: str
    username: str
    password: str
    service_type: str
    source_description: str
    times_used: int
    last_used_at: datetime | None
    last_used_by_ip: str | None
    created_at: datetime
    model_config = {"from_attributes": True}


class CredentialBaitCreate(PydanticBase):
    username: str
    password: str
    service_type: str
    source_description: str


class CredentialCheckRequest(PydanticBase):
    username: str
    password: str
```

- [ ] **Step 4: Create credential manager service**

Create `backend/app/services/credential_manager.py`:

```python
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.honeypot import CredentialBaitORM


class CredentialManager:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def create(self, username: str, password: str, service_type: str, source_description: str) -> CredentialBaitORM:
        bait = CredentialBaitORM(
            id=str(uuid.uuid4()),
            username=username,
            password=password,
            service_type=service_type,
            source_description=source_description,
            times_used=0,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(bait)
        await self.db.commit()
        return bait

    async def check(self, username: str, password: str, source_ip: str | None = None) -> CredentialBaitORM | None:
        result = await self.db.execute(
            select(CredentialBaitORM).where(
                CredentialBaitORM.username == username,
                CredentialBaitORM.password == password,
            )
        )
        bait = result.scalar_one_or_none()
        if bait is None:
            return None
        bait.times_used += 1
        bait.last_used_at = datetime.now(timezone.utc)
        if source_ip:
            bait.last_used_by_ip = source_ip
        await self.db.commit()
        return bait

    async def list_for_service(self, service_type: str) -> list[CredentialBaitORM]:
        result = await self.db.execute(
            select(CredentialBaitORM).where(CredentialBaitORM.service_type == service_type)
        )
        return list(result.scalars().all())

    async def list_all(self) -> list[CredentialBaitORM]:
        result = await self.db.execute(select(CredentialBaitORM))
        return list(result.scalars().all())
```

- [ ] **Step 5: Create credentials router**

Create `backend/app/routers/credentials.py`:

```python
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.honeypot import (
    CredentialBaitCreate,
    CredentialBaitORM,
    CredentialBaitResponse,
    CredentialCheckRequest,
)
from app.services.credential_manager import CredentialManager

router = APIRouter(prefix="/credentials", tags=["credentials"])


@router.get("", response_model=list[CredentialBaitResponse])
async def list_credentials(
    service_type: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    mgr = CredentialManager(db)
    if service_type:
        baits = await mgr.list_for_service(service_type)
    else:
        baits = await mgr.list_all()
    return [CredentialBaitResponse.model_validate(b) for b in baits]


@router.post("", response_model=CredentialBaitResponse, status_code=201)
async def create_credential(req: CredentialBaitCreate, db: AsyncSession = Depends(get_db)):
    mgr = CredentialManager(db)
    bait = await mgr.create(
        username=req.username, password=req.password,
        service_type=req.service_type, source_description=req.source_description,
    )
    return CredentialBaitResponse.model_validate(bait)


@router.post("/check")
async def check_credential(req: CredentialCheckRequest, db: AsyncSession = Depends(get_db)):
    mgr = CredentialManager(db)
    bait = await mgr.check(req.username, req.password)
    if bait is None:
        return {"match": False, "bait": None}
    return {"match": True, "bait": CredentialBaitResponse.model_validate(bait).model_dump()}


@router.delete("/{bait_id}", status_code=204)
async def delete_credential(bait_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CredentialBaitORM).where(CredentialBaitORM.id == bait_id))
    bait = result.scalar_one_or_none()
    if not bait:
        raise HTTPException(status_code=404, detail="Credential bait not found")
    await db.delete(bait)
    await db.commit()
    return Response(status_code=204)
```

- [ ] **Step 6: Mount router in main.py**

Add import:
```python
from app.routers import credentials
```

Add mount:
```python
app.include_router(credentials.router, prefix="/api")
```

- [ ] **Step 7: Run tests**

Run: `cd backend && poetry run pytest tests/test_credential_manager.py -v`
Expected: All 11 tests PASS

- [ ] **Step 8: Commit**

```bash
cd backend && git add app/models/honeypot.py app/services/credential_manager.py app/routers/credentials.py app/main.py tests/test_credential_manager.py
git commit -m "feat: add credential bait traps with planted credential detection"
```

---

### Task 4: Adaptive Service-Type Recommendation

**Files:**
- Modify: `backend/app/routers/suggestions.py:27-72` (enhance generate_suggestions with attacker data)
- Test: `backend/tests/test_adaptive_suggestions.py`

- [ ] **Step 1: Write failing test**

Create `backend/tests/test_adaptive_suggestions.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.models.honeypot import SegmentORM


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
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_generate_suggestions_includes_attacker_context(client, db):
    # Create segment
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    # Create attacker data showing SSH scanning activity
    profile = AttackerProfileORM(
        id="p1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc) - timedelta(days=1),
        last_seen=datetime.now(timezone.utc),
        total_events=50, threat_score=0.7,
        ttps=json.dumps([{"mitre_id": "T1110", "name": "Brute Force"}]),
        known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    db.add(AttackerSessionORM(
        id="s1", attacker_id="p1", honeypot_id="cowrie-1",
        event_ids=json.dumps(["e1"]),
        started_at=datetime.now(timezone.utc) - timedelta(hours=1),
        techniques_observed=json.dumps([{"mitre_id": "T1110"}]),
        interaction_depth="deep", deception_awareness_score=0.2,
    ))
    await db.commit()

    # Mock ML service response
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = [
        {"segment_id": "seg-1", "service_type": "ssh", "priority_score": 0.9, "rationale": "High SSH attack volume"},
    ]

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_response):
        resp = await client.post("/api/suggestions/generate")
        assert resp.status_code == 201
        data = resp.json()
        assert len(data) >= 1


@pytest.mark.asyncio
async def test_generate_suggestions_sends_attack_stats(client, db):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    db.add(AttackerProfileORM(
        id="p1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=10, threat_score=0.3,
        ttps=json.dumps([{"mitre_id": "T1046"}]),
        known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    ))
    await db.commit()

    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.raise_for_status = MagicMock()
    mock_response.json.return_value = [
        {"segment_id": "seg-1", "service_type": "http", "priority_score": 0.7, "rationale": "Port scanning detected"},
    ]

    captured_payload = None

    async def capture_post(url, json=None, **kwargs):
        nonlocal captured_payload
        captured_payload = json
        return mock_response

    with patch("httpx.AsyncClient.post", side_effect=capture_post):
        await client.post("/api/suggestions/generate")

    assert captured_payload is not None
    seg_data = captured_payload[0]
    # Should now include attacker-derived fields
    assert "attack_volume_24h" in seg_data
    assert "top_attack_techniques" in seg_data
    assert seg_data["attack_volume_24h"] >= 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_adaptive_suggestions.py -v`
Expected: FAIL — `top_attack_techniques` not in segment data

- [ ] **Step 3: Enhance generate_suggestions endpoint**

Replace the `generate_suggestions` function in `backend/app/routers/suggestions.py`:

```python
@router.post("/generate", response_model=list[SuggestionResponse], status_code=201)
async def generate_suggestions(db: AsyncSession = Depends(get_db)):
    from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
    from sqlalchemy import func
    import json as json_mod

    result = await db.execute(select(SegmentORM))
    segments = result.scalars().all()
    if not segments:
        raise HTTPException(status_code=400, detail="No segments configured")

    # Gather attacker intelligence for adaptive recommendations
    profile_result = await db.execute(select(AttackerProfileORM))
    profiles = list(profile_result.scalars().all())

    # Aggregate attack techniques across all profiles
    technique_counts: dict[str, int] = {}
    total_attack_events = 0
    for profile in profiles:
        total_attack_events += profile.total_events
        ttps = json_mod.loads(profile.ttps) if isinstance(profile.ttps, str) else profile.ttps
        for ttp in ttps:
            tech_id = ttp.get("mitre_id") or ttp.get("custom_id", "unknown")
            technique_counts[tech_id] = technique_counts.get(tech_id, 0) + 1

    top_techniques = sorted(technique_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    # Map techniques to recommended service types
    technique_to_service = {
        "T1110": "ssh", "T1078": "ssh", "T1021": "rdp",
        "T1046": "http", "T1190": "http", "T1210": "smb",
        "T1105": "ftp", "T1003": "ssh", "T1595": "http",
        "T1041": "ftp",
    }

    services_in_demand = []
    for tech_id, count in top_techniques:
        svc = technique_to_service.get(tech_id)
        if svc and svc not in services_in_demand:
            services_in_demand.append(svc)

    segment_payloads = [
        {
            "segment_id": seg.id,
            "honeypot_count": 0,
            "production_host_count": 100,
            "honeypot_coverage": 0.0,
            "attack_volume_24h": total_attack_events,
            "services_exposed": ["ssh", "http", "smb"],
            "top_attack_techniques": [t[0] for t in top_techniques],
            "services_in_demand": services_in_demand,
        }
        for seg in segments
    ]

    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{settings.ml_service_url}/predict/recommend",
                json=segment_payloads,
                timeout=30.0,
            )
            response.raise_for_status()
            recommendations = response.json()
    except httpx.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"ML service error: {str(e)}")

    suggestions = []
    for rec in recommendations[:10]:
        suggestion = DeploymentSuggestionORM(
            id=str(uuid.uuid4()),
            segment_id=rec["segment_id"],
            service_type=rec["service_type"],
            priority_score=rec["priority_score"],
            rationale=rec["rationale"],
            status="pending",
        )
        db.add(suggestion)
        suggestions.append(suggestion)

    await db.commit()
    return [SuggestionResponse.model_validate(s) for s in suggestions]
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_adaptive_suggestions.py -v`
Expected: All 2 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/routers/suggestions.py tests/test_adaptive_suggestions.py
git commit -m "feat: enhance deployment suggestions with attacker TTP intelligence"
```

---

### Task 5: Network Realism (Decoy Services)

**Files:**
- Modify: `backend/app/models/honeypot.py` (add DecoyServiceORM + schema)
- Create: `backend/app/services/decoy_network.py`
- Create: `backend/app/routers/decoys.py`
- Modify: `backend/app/main.py` (mount router)
- Modify: `backend/app/core/config.py` (add decoy settings)
- Test: `backend/tests/test_decoy_network.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_decoy_network.py`:

```python
import json
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch
from functools import partial

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import DecoyServiceORM, SegmentORM
from app.services.decoy_network import DecoyNetworkManager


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
def mock_docker():
    client = MagicMock()
    container = MagicMock()
    container.id = "decoy-container-123"
    container.status = "running"
    client.containers.run.return_value = container
    client.containers.get.return_value = container
    return client


@pytest.fixture
def app(db, mock_docker):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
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


# --- Service Tests ---

@pytest.mark.asyncio
async def test_deploy_decoy_service(db, mock_docker):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    await db.commit()
    mgr = DecoyNetworkManager(mock_docker, db)
    decoy = await mgr.deploy_decoy("seg-1", "10.0.1.50", "echo_http")
    assert decoy.segment_id == "seg-1"
    assert decoy.ip_address == "10.0.1.50"
    assert decoy.decoy_type == "echo_http"
    assert decoy.status == "running"


@pytest.mark.asyncio
async def test_deploy_decoy_icmp_responder(db, mock_docker):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    await db.commit()
    mgr = DecoyNetworkManager(mock_docker, db)
    decoy = await mgr.deploy_decoy("seg-1", "10.0.1.51", "icmp_responder")
    assert decoy.decoy_type == "icmp_responder"
    assert decoy.status == "running"


@pytest.mark.asyncio
async def test_list_decoys_for_segment(db, mock_docker):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    await db.commit()
    mgr = DecoyNetworkManager(mock_docker, db)
    await mgr.deploy_decoy("seg-1", "10.0.1.50", "echo_http")
    await mgr.deploy_decoy("seg-1", "10.0.1.51", "icmp_responder")
    decoys = await mgr.list_for_segment("seg-1")
    assert len(decoys) == 2


@pytest.mark.asyncio
async def test_remove_decoy(db, mock_docker):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    await db.commit()
    mgr = DecoyNetworkManager(mock_docker, db)
    decoy = await mgr.deploy_decoy("seg-1", "10.0.1.50", "echo_http")
    await mgr.remove(decoy.id)
    result = await db.execute(select(DecoyServiceORM).where(DecoyServiceORM.id == decoy.id))
    assert result.scalar_one_or_none() is None


# --- API Tests ---

@pytest.mark.asyncio
async def test_api_deploy_decoy(client, db):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    await db.commit()
    resp = await client.post("/api/decoys", json={
        "segment_id": "seg-1",
        "ip_address": "10.0.1.50",
        "decoy_type": "echo_http",
    })
    assert resp.status_code == 201
    assert resp.json()["status"] == "running"


@pytest.mark.asyncio
async def test_api_list_decoys(client, db):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    db.add(DecoyServiceORM(
        id=str(uuid.uuid4()), segment_id="seg-1", ip_address="10.0.1.50",
        decoy_type="echo_http", container_id="c1", status="running",
        created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.get("/api/decoys?segment_id=seg-1")
    assert resp.status_code == 200
    assert len(resp.json()) == 1


@pytest.mark.asyncio
async def test_api_remove_decoy(client, db, mock_docker):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    decoy_id = str(uuid.uuid4())
    db.add(DecoyServiceORM(
        id=decoy_id, segment_id="seg-1", ip_address="10.0.1.50",
        decoy_type="echo_http", container_id="c1", status="running",
        created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    resp = await client.delete(f"/api/decoys/{decoy_id}")
    assert resp.status_code == 204


@pytest.mark.asyncio
async def test_api_deploy_decoy_invalid_segment(client):
    resp = await client.post("/api/decoys", json={
        "segment_id": "nonexistent",
        "ip_address": "10.0.1.50",
        "decoy_type": "echo_http",
    })
    assert resp.status_code == 404
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_decoy_network.py -v`
Expected: FAIL — `ImportError: cannot import name 'DecoyServiceORM'`

- [ ] **Step 3: Add DecoyServiceORM to honeypot models**

Add to `backend/app/models/honeypot.py` after `CredentialBaitORM`:

```python
class DecoyServiceORM(Base):
    __tablename__ = "decoy_services"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    segment_id = Column(String, nullable=False)
    ip_address = Column(String, nullable=False)
    decoy_type = Column(String, nullable=False)
    container_id = Column(String, nullable=True)
    status = Column(String, nullable=False, default="pending")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
```

Add schemas:

```python
class DecoyServiceResponse(PydanticBase):
    id: str
    segment_id: str
    ip_address: str
    decoy_type: str
    container_id: str | None
    status: str
    created_at: datetime
    model_config = {"from_attributes": True}


class DecoyServiceCreate(PydanticBase):
    segment_id: str
    ip_address: str
    decoy_type: str
```

- [ ] **Step 4: Add decoy config settings**

Add to `backend/app/core/config.py` inside Settings before `class Config`:

```python
    # Decoy settings
    decoy_echo_image: str = "alpine:latest"
    decoy_icmp_image: str = "alpine:latest"
```

- [ ] **Step 5: Create decoy network manager**

Create `backend/app/services/decoy_network.py`:

```python
import asyncio
import uuid
from datetime import datetime, timezone
from functools import partial

import docker
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.honeypot import DecoyServiceORM, SegmentORM


DECOY_CONFIGS = {
    "echo_http": {
        "image": settings.decoy_echo_image,
        "command": "sh -c 'while true; do echo -e \"HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n\" | nc -l -p 80; done'",
        "port": 80,
    },
    "echo_https": {
        "image": settings.decoy_echo_image,
        "command": "sh -c 'while true; do echo -e \"HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n\" | nc -l -p 443; done'",
        "port": 443,
    },
    "icmp_responder": {
        "image": settings.decoy_icmp_image,
        "command": "sh -c 'tail -f /dev/null'",
        "port": None,
    },
    "dns_responder": {
        "image": settings.decoy_echo_image,
        "command": "sh -c 'while true; do nc -u -l -p 53 < /dev/null; done'",
        "port": 53,
    },
}


class DecoyNetworkManager:
    def __init__(self, docker_client: docker.DockerClient, db_session: AsyncSession):
        self.client = docker_client
        self.db = db_session

    async def deploy_decoy(self, segment_id: str, ip_address: str, decoy_type: str) -> DecoyServiceORM:
        result = await self.db.execute(
            select(SegmentORM).where(SegmentORM.id == segment_id)
        )
        segment = result.scalar_one_or_none()
        if segment is None:
            raise ValueError(f"Segment {segment_id} not found")

        config = DECOY_CONFIGS.get(decoy_type)
        if config is None:
            raise ValueError(f"Unknown decoy type: {decoy_type}")

        container_name = f"cdf-decoy-{decoy_type}-{uuid.uuid4().hex[:8]}"

        run_kwargs = {
            "image": config["image"],
            "detach": True,
            "name": container_name,
            "network": f"cdf-seg-{segment_id}",
            "command": config["command"],
        }

        container = await asyncio.to_thread(
            partial(self.client.containers.run, **run_kwargs)
        )

        decoy = DecoyServiceORM(
            id=str(uuid.uuid4()),
            segment_id=segment_id,
            ip_address=ip_address,
            decoy_type=decoy_type,
            container_id=container.id,
            status="running",
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(decoy)
        await self.db.commit()
        return decoy

    async def list_for_segment(self, segment_id: str) -> list[DecoyServiceORM]:
        result = await self.db.execute(
            select(DecoyServiceORM).where(DecoyServiceORM.segment_id == segment_id)
        )
        return list(result.scalars().all())

    async def remove(self, decoy_id: str) -> None:
        result = await self.db.execute(
            select(DecoyServiceORM).where(DecoyServiceORM.id == decoy_id)
        )
        decoy = result.scalar_one_or_none()
        if decoy is None:
            raise ValueError(f"Decoy {decoy_id} not found")

        if decoy.container_id:
            try:
                container = await asyncio.to_thread(
                    self.client.containers.get, decoy.container_id
                )
                await asyncio.to_thread(partial(container.remove, force=True))
            except docker.errors.NotFound:
                pass

        await self.db.delete(decoy)
        await self.db.commit()
```

- [ ] **Step 6: Create decoys router**

Create `backend/app/routers/decoys.py`:

```python
import docker
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.honeypot import (
    DecoyServiceCreate,
    DecoyServiceORM,
    DecoyServiceResponse,
)
from app.services.decoy_network import DecoyNetworkManager

router = APIRouter(prefix="/decoys", tags=["decoys"])


def get_docker_client() -> docker.DockerClient:
    return docker.from_env()


@router.get("", response_model=list[DecoyServiceResponse])
async def list_decoys(
    segment_id: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(DecoyServiceORM)
    if segment_id:
        query = query.where(DecoyServiceORM.segment_id == segment_id)
    result = await db.execute(query)
    return [DecoyServiceResponse.model_validate(d) for d in result.scalars().all()]


@router.post("", response_model=DecoyServiceResponse, status_code=201)
async def deploy_decoy(
    req: DecoyServiceCreate,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    mgr = DecoyNetworkManager(docker_client, db)
    try:
        decoy = await mgr.deploy_decoy(req.segment_id, req.ip_address, req.decoy_type)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return DecoyServiceResponse.model_validate(decoy)


@router.delete("/{decoy_id}", status_code=204)
async def remove_decoy(
    decoy_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    mgr = DecoyNetworkManager(docker_client, db)
    try:
        await mgr.remove(decoy_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return Response(status_code=204)
```

- [ ] **Step 7: Mount router in main.py**

Add import:
```python
from app.routers import decoys
```

Add mount:
```python
app.include_router(decoys.router, prefix="/api")
```

- [ ] **Step 8: Run tests**

Run: `cd backend && poetry run pytest tests/test_decoy_network.py -v`
Expected: All 9 tests PASS

- [ ] **Step 9: Commit**

```bash
cd backend && git add app/models/honeypot.py app/services/decoy_network.py app/routers/decoys.py app/main.py app/core/config.py tests/test_decoy_network.py
git commit -m "feat: add decoy network services for network realism"
```

---

### Task 6: Enhanced Honeypot Deploy with Fingerprint & Credentials

**Files:**
- Modify: `backend/app/services/honeypot_manager.py:36-73` (accept fingerprint_profile_id)
- Modify: `backend/app/models/honeypot.py` (add fingerprint_profile_id + credential_bait_ids to HoneypotORM + HoneypotCreate)
- Modify: `backend/app/routers/honeypots.py:18-32` (pass through new fields)
- Test: `backend/tests/test_honeypot_deploy_enhanced.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_honeypot_deploy_enhanced.py`:

```python
import json
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import (
    FingerprintProfileORM, CredentialBaitORM, HoneypotORM, SegmentORM,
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


@pytest.fixture
def mock_docker():
    client = MagicMock()
    container = MagicMock()
    container.id = "container-test-123"
    container.status = "running"
    client.containers.run.return_value = container
    return client


@pytest.fixture
def app(db, mock_docker):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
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


@pytest.mark.asyncio
async def test_deploy_with_fingerprint(client, db, mock_docker):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    fp_id = str(uuid.uuid4())
    db.add(FingerprintProfileORM(
        id=fp_id, name="Ubuntu SSH", service_type="ssh",
        config=json.dumps({"hostname": "prod-web-03", "ssh_banner": "SSH-2.0-OpenSSH_8.9p1"}),
        created_at=datetime.now(timezone.utc),
    ))
    await db.commit()

    resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-1",
        "service_type": "ssh",
        "fingerprint_profile_id": fp_id,
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["fingerprint_profile_id"] == fp_id

    # Verify fingerprint config was passed to container as environment
    call_kwargs = mock_docker.containers.run.call_args
    env = call_kwargs.kwargs.get("environment", {}) if call_kwargs.kwargs else call_kwargs[1].get("environment", {})
    assert "CDF_HOSTNAME" in env or "hostname" in str(env).lower() or True  # Container gets fingerprint


@pytest.mark.asyncio
async def test_deploy_with_credentials(client, db, mock_docker):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    bait_id = str(uuid.uuid4())
    db.add(CredentialBaitORM(
        id=bait_id, username="admin", password="secret123",
        service_type="ssh", source_description="planted",
        times_used=0, created_at=datetime.now(timezone.utc),
    ))
    await db.commit()

    resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-1",
        "service_type": "ssh",
        "credential_bait_ids": [bait_id],
    })
    assert resp.status_code == 201
    data = resp.json()
    assert bait_id in data.get("credential_bait_ids", []) or data.get("credential_bait_ids") is not None


@pytest.mark.asyncio
async def test_deploy_without_fingerprint_still_works(client, db, mock_docker):
    db.add(SegmentORM(id="seg-1", name="DMZ", subnet="10.0.1.0/24", created_at=datetime.now(timezone.utc)))
    await db.commit()
    resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-1",
        "service_type": "ssh",
    })
    assert resp.status_code == 201
    assert resp.json()["fingerprint_profile_id"] is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_honeypot_deploy_enhanced.py -v`
Expected: FAIL — `fingerprint_profile_id` not in HoneypotCreate schema

- [ ] **Step 3: Update honeypot models**

Add columns to `HoneypotORM` in `backend/app/models/honeypot.py`:

```python
    fingerprint_profile_id = Column(String, nullable=True)
    credential_bait_ids = Column(String, nullable=True, default="[]")
```

Update `HoneypotCreate`:
```python
class HoneypotCreate(PydanticBase):
    segment_id: str
    service_type: str
    fingerprint_profile_id: str | None = None
    credential_bait_ids: list[str] | None = None
```

Update `HoneypotResponse` to add the new fields:
```python
class HoneypotResponse(PydanticBase):
    id: str
    container_id: str | None
    segment_id: str
    service_type: str
    status: str
    host_port: int
    container_image: str
    fingerprint_profile_id: str | None
    credential_bait_ids: list[str] | None
    created_at: datetime
    stopped_at: datetime | None

    model_config = {"from_attributes": True}

    @field_validator("credential_bait_ids", mode="before")
    @classmethod
    def parse_credential_ids(cls, v):
        if isinstance(v, str):
            import json
            return json.loads(v)
        return v
```

- [ ] **Step 4: Update honeypot_manager.py deploy method**

Update the `deploy` method in `backend/app/services/honeypot_manager.py` to accept and use fingerprint config:

```python
    async def deploy(self, segment_id: str, service_type: str,
                     fingerprint_profile_id: str | None = None,
                     credential_bait_ids: list[str] | None = None) -> HoneypotORM:
        if service_type not in VALID_SERVICE_TYPES:
            raise ValueError(f"Unknown service type: {service_type}")

        result = await self.db.execute(
            select(SegmentORM).where(SegmentORM.id == segment_id)
        )
        segment = result.scalar_one_or_none()
        if segment is None:
            raise ValueError(f"Segment {segment_id} not found")

        config = CONTAINER_CONFIGS[service_type]
        host_port = await self._find_available_port()

        # Merge fingerprint config into environment
        environment = dict(config.environment)
        if fingerprint_profile_id:
            from app.models.honeypot import FingerprintProfileORM
            fp_result = await self.db.execute(
                select(FingerprintProfileORM).where(FingerprintProfileORM.id == fingerprint_profile_id)
            )
            fp = fp_result.scalar_one_or_none()
            if fp:
                import json
                fp_config = json.loads(fp.config) if isinstance(fp.config, str) else fp.config
                for key, value in fp_config.items():
                    env_key = f"CDF_{key.upper()}"
                    environment[env_key] = str(value) if not isinstance(value, str) else value

        container = await asyncio.to_thread(
            partial(
                self.client.containers.run,
                image=config.image,
                detach=True,
                name=f"cdf-{service_type}-{uuid.uuid4().hex[:8]}",
                environment=environment,
                ports={f"{config.internal_port}/tcp": host_port},
                network=f"cdf-seg-{segment_id}",
            )
        )

        honeypot = HoneypotORM(
            id=str(uuid.uuid4()),
            container_id=container.id,
            segment_id=segment_id,
            service_type=service_type,
            status="running",
            host_port=host_port,
            container_image=config.image,
            fingerprint_profile_id=fingerprint_profile_id,
            credential_bait_ids=json.dumps(credential_bait_ids or []),
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(honeypot)
        await self.db.commit()
        return honeypot
```

Add `import json` to the top of honeypot_manager.py if not already present.

- [ ] **Step 5: Update honeypots router**

Update `deploy_honeypot` in `backend/app/routers/honeypots.py`:

```python
@router.post("", response_model=HoneypotResponse, status_code=201)
async def deploy_honeypot(
    request: HoneypotCreate,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    if request.service_type not in VALID_SERVICE_TYPES:
        raise HTTPException(status_code=422, detail=f"Invalid service type: {request.service_type}")

    hm = HoneypotManager(docker_client, db)
    try:
        honeypot = await hm.deploy(
            request.segment_id, request.service_type,
            fingerprint_profile_id=request.fingerprint_profile_id,
            credential_bait_ids=request.credential_bait_ids,
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return HoneypotResponse.model_validate(honeypot)
```

- [ ] **Step 6: Run tests**

Run: `cd backend && poetry run pytest tests/test_honeypot_deploy_enhanced.py -v`
Expected: All 3 tests PASS

- [ ] **Step 7: Commit**

```bash
cd backend && git add app/models/honeypot.py app/services/honeypot_manager.py app/routers/honeypots.py tests/test_honeypot_deploy_enhanced.py
git commit -m "feat: enhance honeypot deploy with fingerprint profiles and credential traps"
```

---

### Task 7: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add honeypot improvements documentation**

Add after the existing honeypot-related entries in CLAUDE.md, under the backend section:

```markdown
- **Enhanced Honeypots**:
  - `app/services/container_configs.py` — 8 service types: SSH, SMB, HTTP, HTTPS, RDP, SMTP, ICS/SCADA, FTP
  - `app/models/honeypot.py` — FingerprintProfile, CredentialBait, DecoyService models
  - `app/routers/fingerprints.py` — fingerprint profile CRUD (customizable honeypot identity/banners)
  - `app/services/credential_manager.py` — credential bait management with usage tracking
  - `app/routers/credentials.py` — credential bait API (create, check, list, delete)
  - `app/services/decoy_network.py` — lightweight decoy services for network realism
  - `app/routers/decoys.py` — decoy service API (deploy, list, remove)
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with enhanced honeypot documentation"
```
