# Honeypot Deployment & Management Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Docker-based honeypot deployment, network segment management, and ML-driven deployment suggestions to the FastAPI backend.

**Architecture:** Backend uses Docker SDK (`docker-py`) via a `HoneypotManager` service class. Each network segment maps to a Docker bridge network. ML recommender output is stored as suggestions that users approve/reject via API. SQLite + SQLAlchemy async for persistence.

**Tech Stack:** Python 3.12, FastAPI, Docker SDK (docker-py), SQLAlchemy async, aiosqlite, httpx, pytest

---

## File Map

### New files to create:
- `backend/app/models/__init__.py` — package init
- `backend/app/models/database.py` — SQLite async engine + session factory
- `backend/app/models/honeypot.py` — SQLAlchemy ORM models + pydantic schemas
- `backend/app/services/__init__.py` — package init
- `backend/app/services/container_configs.py` — per-service-type container definitions
- `backend/app/services/network_manager.py` — Docker bridge network management
- `backend/app/services/honeypot_manager.py` — Docker container lifecycle
- `backend/app/routers/segments.py` — segment CRUD endpoints
- `backend/app/routers/honeypots.py` — honeypot CRUD + logs endpoints
- `backend/app/routers/suggestions.py` — ML suggestion generate/approve/reject
- `backend/tests/test_network_manager.py` — NetworkManager unit tests
- `backend/tests/test_honeypot_manager.py` — HoneypotManager unit tests
- `backend/tests/test_honeypots_api.py` — API integration tests

### Files to modify:
- `backend/pyproject.toml` — add docker, sqlalchemy, aiosqlite deps
- `backend/app/core/config.py` — add Docker + DB settings
- `backend/app/main.py` — add lifespan, mount new routers
- `.gitignore` — add backend/data/

---

### Task 1: Dependencies and Project Setup

**Files:**
- Modify: `backend/pyproject.toml`
- Modify: `.gitignore`
- Create: `backend/app/models/__init__.py`
- Create: `backend/app/services/__init__.py`

- [ ] **Step 1: Update pyproject.toml**

Add to `[tool.poetry.dependencies]` in `backend/pyproject.toml`:

```toml
docker = "^7.0"
sqlalchemy = {extras = ["asyncio"], version = "^2.0"}
aiosqlite = "^0.20"
httpx = "^0.28"
```

Move `httpx` from dev dependencies to main dependencies (it's needed at runtime for calling the ML service). Remove the duplicate from dev deps.

Full `backend/pyproject.toml`:

```toml
[tool.poetry]
name = "backend"
version = "0.1.0"
description = "FastAPI backend for the Cyber Deception Framework"
authors = []
packages = [{include = "app"}]

[tool.poetry.dependencies]
python = "^3.12"
fastapi = "^0.115"
uvicorn = {extras = ["standard"], version = "^0.34"}
pydantic = "^2.0"
pydantic-settings = "^2.0"
ml = {path = "../ml", develop = true}
docker = "^7.0"
sqlalchemy = {extras = ["asyncio"], version = "^2.0"}
aiosqlite = "^0.20"
httpx = "^0.28"

[tool.poetry.group.dev.dependencies]
pytest = "^8.0"
pytest-asyncio = "^0.25"

[build-system]
requires = ["poetry-core"]
build-backend = "poetry.core.masonry.api"
```

- [ ] **Step 2: Add backend data directory to .gitignore**

Append to `.gitignore`:

```
# Backend database
backend/data/
```

- [ ] **Step 3: Create package inits**

Create `backend/app/models/__init__.py`:

```python
"""Database models and schemas."""
```

Create `backend/app/services/__init__.py`:

```python
"""Business logic services."""
```

- [ ] **Step 4: Commit**

```bash
git add backend/pyproject.toml .gitignore backend/app/models/__init__.py backend/app/services/__init__.py
git commit -m "chore(backend): add honeypot management dependencies and package structure"
```

---

### Task 2: Database Setup and ORM Models

**Files:**
- Create: `backend/app/models/database.py`
- Create: `backend/app/models/honeypot.py`
- Modify: `backend/app/core/config.py`

- [ ] **Step 1: Update config with DB and Docker settings**

Replace `backend/app/core/config.py`:

```python
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = "Cyber Deception Framework"
    debug: bool = False

    # Database
    database_url: str = "sqlite+aiosqlite:///./data/cdf.db"

    # Docker
    docker_base_url: str = "unix:///var/run/docker.sock"

    # Honeypot port range
    honeypot_port_min: int = 10000
    honeypot_port_max: int = 11000

    # ML inference service
    ml_service_url: str = "http://localhost:8001"

    class Config:
        env_file = ".env"


settings = Settings()
```

- [ ] **Step 2: Create database module**

Create `backend/app/models/database.py`:

```python
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings


class Base(DeclarativeBase):
    pass


# Ensure data directory exists
db_path = settings.database_url.replace("sqlite+aiosqlite:///", "")
Path(db_path).parent.mkdir(parents=True, exist_ok=True)

engine = create_async_engine(settings.database_url, echo=settings.debug)
async_session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def get_db() -> AsyncSession:
    async with async_session_factory() as session:
        yield session


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
```

- [ ] **Step 3: Create ORM models and pydantic schemas**

Create `backend/app/models/honeypot.py`:

```python
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase
from sqlalchemy import Column, DateTime, Float, Integer, String

from app.models.database import Base


# --- SQLAlchemy ORM Models ---

class SegmentORM(Base):
    __tablename__ = "segments"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    network_id = Column(String, nullable=True)
    subnet = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class HoneypotORM(Base):
    __tablename__ = "honeypots"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    container_id = Column(String, nullable=True)
    segment_id = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    host_port = Column(Integer, nullable=False)
    container_image = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    stopped_at = Column(DateTime, nullable=True)


class DeploymentSuggestionORM(Base):
    __tablename__ = "deployment_suggestions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    segment_id = Column(String, nullable=False)
    service_type = Column(String, nullable=False)
    priority_score = Column(Float, nullable=False)
    rationale = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    reviewed_at = Column(DateTime, nullable=True)


# --- Pydantic Schemas (API request/response) ---

class SegmentCreate(PydanticBase):
    id: str
    name: str
    subnet: str


class SegmentResponse(PydanticBase):
    id: str
    name: str
    network_id: str | None
    subnet: str
    honeypot_count: int = 0
    created_at: datetime

    model_config = {"from_attributes": True}


class HoneypotCreate(PydanticBase):
    segment_id: str
    service_type: str


class HoneypotResponse(PydanticBase):
    id: str
    container_id: str | None
    segment_id: str
    service_type: str
    status: str
    host_port: int
    container_image: str
    created_at: datetime
    stopped_at: datetime | None

    model_config = {"from_attributes": True}


class SuggestionResponse(PydanticBase):
    id: str
    segment_id: str
    service_type: str
    priority_score: float
    rationale: str
    status: str
    created_at: datetime
    reviewed_at: datetime | None

    model_config = {"from_attributes": True}
```

- [ ] **Step 4: Commit**

```bash
git add backend/app/core/config.py backend/app/models/database.py backend/app/models/honeypot.py
git commit -m "feat(backend): add database setup and ORM models for honeypots"
```

---

### Task 3: Container Configs

**Files:**
- Create: `backend/app/services/container_configs.py`

- [ ] **Step 1: Implement container configs**

Create `backend/app/services/container_configs.py`:

```python
from dataclasses import dataclass, field


@dataclass
class ContainerConfig:
    image: str
    internal_port: int
    environment: dict[str, str] = field(default_factory=dict)
    volumes: dict[str, str] = field(default_factory=dict)
    command: str | None = None


CONTAINER_CONFIGS: dict[str, ContainerConfig] = {
    "ssh": ContainerConfig(
        image="cowrie/cowrie:latest",
        internal_port=2222,
        environment={"COWRIE_OUTPUT_JSON": "true"},
        volumes={"cowrie_logs": "/cowrie/var/log/cowrie"},
    ),
    "smb": ContainerConfig(
        image="dinotools/dionaea:latest",
        internal_port=445,
        environment={},
        volumes={"dionaea_logs": "/opt/dionaea/var/log"},
    ),
    "http": ContainerConfig(
        image="mushorg/glastopf:latest",
        internal_port=80,
        environment={},
        volumes={"web_logs": "/opt/glastopf/log"},
    ),
}

VALID_SERVICE_TYPES = set(CONTAINER_CONFIGS.keys())
```

- [ ] **Step 2: Commit**

```bash
git add backend/app/services/container_configs.py
git commit -m "feat(backend): add container config definitions for honeypot types"
```

---

### Task 4: NetworkManager

**Files:**
- Create: `backend/app/services/network_manager.py`
- Create: `backend/tests/test_network_manager.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_network_manager.py`:

```python
import asyncio
from unittest.mock import MagicMock, patch

import pytest

from app.services.network_manager import NetworkManager


@pytest.fixture
def mock_docker():
    client = MagicMock()
    client.networks = MagicMock()
    return client


@pytest.fixture
def network_manager(mock_docker):
    return NetworkManager(mock_docker)


def test_create_segment_network(network_manager, mock_docker):
    mock_network = MagicMock()
    mock_network.id = "net-abc123"
    mock_docker.networks.create.return_value = mock_network

    result = asyncio.get_event_loop().run_until_complete(
        network_manager.create_segment_network("seg-001", "172.20.1.0/24")
    )

    assert result == "net-abc123"
    mock_docker.networks.create.assert_called_once_with(
        name="cdf-seg-seg-001",
        driver="bridge",
        ipam=pytest.approx_any,  # We'll check the call args more loosely
    )


def test_create_segment_network_name_and_driver(network_manager, mock_docker):
    mock_network = MagicMock()
    mock_network.id = "net-abc123"
    mock_docker.networks.create.return_value = mock_network

    asyncio.get_event_loop().run_until_complete(
        network_manager.create_segment_network("seg-002", "172.20.2.0/24")
    )

    call_kwargs = mock_docker.networks.create.call_args
    assert call_kwargs.kwargs["name"] == "cdf-seg-seg-002"
    assert call_kwargs.kwargs["driver"] == "bridge"


def test_remove_segment_network(network_manager, mock_docker):
    mock_network = MagicMock()
    mock_docker.networks.get.return_value = mock_network

    asyncio.get_event_loop().run_until_complete(
        network_manager.remove_segment_network("seg-001")
    )

    mock_docker.networks.get.assert_called_once_with("cdf-seg-seg-001")
    mock_network.remove.assert_called_once()


def test_remove_nonexistent_network_handles_gracefully(network_manager, mock_docker):
    from docker.errors import NotFound
    mock_docker.networks.get.side_effect = NotFound("not found")

    # Should not raise
    asyncio.get_event_loop().run_until_complete(
        network_manager.remove_segment_network("seg-999")
    )


def test_list_networks(network_manager, mock_docker):
    mock_net1 = MagicMock()
    mock_net1.name = "cdf-seg-seg-001"
    mock_net1.id = "net-1"
    mock_net1.attrs = {"IPAM": {"Config": [{"Subnet": "172.20.1.0/24"}]}}

    mock_net2 = MagicMock()
    mock_net2.name = "bridge"
    mock_net2.id = "net-default"
    mock_net2.attrs = {}

    mock_docker.networks.list.return_value = [mock_net1, mock_net2]

    result = asyncio.get_event_loop().run_until_complete(
        network_manager.list_networks()
    )

    # Should only return cdf- prefixed networks
    assert len(result) == 1
    assert result[0]["name"] == "cdf-seg-seg-001"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_network_manager.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement NetworkManager**

Create `backend/app/services/network_manager.py`:

```python
import asyncio
from functools import partial

import docker
from docker.errors import NotFound
from docker.types import IPAMConfig, IPAMPool


class NetworkManager:
    """Manages Docker bridge networks for honeypot segments."""

    def __init__(self, docker_client: docker.DockerClient) -> None:
        self.client = docker_client

    def _network_name(self, segment_id: str) -> str:
        return f"cdf-seg-{segment_id}"

    async def create_segment_network(self, segment_id: str, subnet: str) -> str:
        """Create a Docker bridge network for a segment. Returns the network ID."""
        ipam_pool = IPAMPool(subnet=subnet)
        ipam_config = IPAMConfig(pool_configs=[ipam_pool])

        network = await asyncio.to_thread(
            partial(
                self.client.networks.create,
                name=self._network_name(segment_id),
                driver="bridge",
                ipam=ipam_config,
            )
        )
        return network.id

    async def remove_segment_network(self, segment_id: str) -> None:
        """Remove a segment's Docker network. No-op if not found."""
        try:
            network = await asyncio.to_thread(
                self.client.networks.get, self._network_name(segment_id)
            )
            await asyncio.to_thread(network.remove)
        except NotFound:
            pass

    async def list_networks(self) -> list[dict]:
        """List all CDF-managed Docker networks."""
        networks = await asyncio.to_thread(self.client.networks.list)
        result = []
        for net in networks:
            if net.name.startswith("cdf-seg-"):
                ipam = net.attrs.get("IPAM", {}).get("Config", [{}])
                subnet = ipam[0].get("Subnet", "") if ipam else ""
                result.append({
                    "name": net.name,
                    "id": net.id,
                    "subnet": subnet,
                })
        return result
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_network_manager.py -v`
Expected: All 5 PASS

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/network_manager.py backend/tests/test_network_manager.py
git commit -m "feat(backend): add NetworkManager for Docker bridge networks"
```

---

### Task 5: HoneypotManager

**Files:**
- Create: `backend/app/services/honeypot_manager.py`
- Create: `backend/tests/test_honeypot_manager.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_honeypot_manager.py`:

```python
import asyncio
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.honeypot_manager import HoneypotManager


@pytest.fixture
def mock_docker():
    client = MagicMock()
    client.containers = MagicMock()
    return client


@pytest.fixture
def mock_db_session():
    session = AsyncMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    session.add = MagicMock()
    session.delete = MagicMock()
    return session


@pytest.fixture
def manager(mock_docker, mock_db_session):
    return HoneypotManager(mock_docker, mock_db_session)


def _make_segment(seg_id="seg-001", network_id="net-abc"):
    seg = SegmentORM()
    seg.id = seg_id
    seg.name = "Test Segment"
    seg.network_id = network_id
    seg.subnet = "172.20.1.0/24"
    seg.created_at = datetime.now(timezone.utc)
    return seg


def test_deploy_creates_container(manager, mock_docker, mock_db_session):
    # Mock segment lookup
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = _make_segment()
    mock_db_session.execute.return_value = mock_result

    # Mock port query (no used ports)
    mock_port_result = MagicMock()
    mock_port_result.scalars.return_value.all.return_value = []
    # Second execute call returns port list
    mock_db_session.execute = AsyncMock(side_effect=[mock_result, mock_port_result])

    mock_container = MagicMock()
    mock_container.id = "container-xyz"
    mock_docker.containers.run.return_value = mock_container

    honeypot = asyncio.get_event_loop().run_until_complete(
        manager.deploy("seg-001", "ssh")
    )

    assert honeypot.segment_id == "seg-001"
    assert honeypot.service_type == "ssh"
    assert honeypot.status == "running"
    assert honeypot.container_id == "container-xyz"
    assert honeypot.host_port == 10000
    mock_docker.containers.run.assert_called_once()


def test_deploy_allocates_unique_ports(manager, mock_docker, mock_db_session):
    # First deploy: no used ports
    seg = _make_segment()
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = seg

    mock_port_result = MagicMock()
    mock_port_result.scalars.return_value.all.return_value = [10000, 10001]

    mock_db_session.execute = AsyncMock(side_effect=[mock_result, mock_port_result])

    mock_container = MagicMock()
    mock_container.id = "container-2"
    mock_docker.containers.run.return_value = mock_container

    honeypot = asyncio.get_event_loop().run_until_complete(
        manager.deploy("seg-001", "ssh")
    )

    assert honeypot.host_port == 10002


def test_deploy_invalid_service_type_raises(manager, mock_docker, mock_db_session):
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = _make_segment()
    mock_db_session.execute = AsyncMock(return_value=mock_result)

    with pytest.raises(ValueError, match="Unknown service type"):
        asyncio.get_event_loop().run_until_complete(
            manager.deploy("seg-001", "invalid_type")
        )


def test_deploy_nonexistent_segment_raises(manager, mock_docker, mock_db_session):
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = None
    mock_db_session.execute = AsyncMock(return_value=mock_result)

    with pytest.raises(ValueError, match="Segment .* not found"):
        asyncio.get_event_loop().run_until_complete(
            manager.deploy("seg-999", "ssh")
        )


def test_stop_updates_status(manager, mock_docker, mock_db_session):
    hp = HoneypotORM()
    hp.id = str(uuid.uuid4())
    hp.container_id = "container-xyz"
    hp.status = "running"
    hp.segment_id = "seg-001"
    hp.service_type = "ssh"
    hp.host_port = 10000
    hp.container_image = "cowrie/cowrie:latest"
    hp.created_at = datetime.now(timezone.utc)
    hp.stopped_at = None

    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = hp
    mock_db_session.execute = AsyncMock(return_value=mock_result)

    mock_container = MagicMock()
    mock_docker.containers.get.return_value = mock_container

    result = asyncio.get_event_loop().run_until_complete(
        manager.stop(hp.id)
    )

    mock_container.stop.assert_called_once()
    assert result.status == "stopped"
    assert result.stopped_at is not None


def test_get_logs(manager, mock_docker, mock_db_session):
    hp = HoneypotORM()
    hp.id = str(uuid.uuid4())
    hp.container_id = "container-xyz"
    hp.status = "running"

    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = hp
    mock_db_session.execute = AsyncMock(return_value=mock_result)

    mock_container = MagicMock()
    mock_container.logs.return_value = b"line1\nline2\nline3\n"
    mock_docker.containers.get.return_value = mock_container

    logs = asyncio.get_event_loop().run_until_complete(
        manager.get_logs(hp.id, tail=10)
    )

    assert logs == ["line1", "line2", "line3"]
    mock_container.logs.assert_called_once_with(tail=10)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_honeypot_manager.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement HoneypotManager**

Create `backend/app/services/honeypot_manager.py`:

```python
import asyncio
import uuid
from datetime import datetime, timezone
from functools import partial

import docker
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.container_configs import CONTAINER_CONFIGS, VALID_SERVICE_TYPES
from app.core.config import settings


class HoneypotManager:
    """Manages honeypot container lifecycle via Docker SDK."""

    def __init__(self, docker_client: docker.DockerClient, db_session: AsyncSession) -> None:
        self.client = docker_client
        self.db = db_session

    async def _find_available_port(self) -> int:
        """Find the lowest unused port in the configured range."""
        result = await self.db.execute(
            select(HoneypotORM.host_port).where(
                HoneypotORM.status.in_(["pending", "running"])
            )
        )
        used_ports = set(result.scalars().all())

        for port in range(settings.honeypot_port_min, settings.honeypot_port_max):
            if port not in used_ports:
                return port

        raise RuntimeError("No available ports in range")

    async def deploy(self, segment_id: str, service_type: str) -> HoneypotORM:
        """Deploy a new honeypot container to a segment."""
        if service_type not in VALID_SERVICE_TYPES:
            raise ValueError(f"Unknown service type: {service_type}")

        # Look up segment
        result = await self.db.execute(
            select(SegmentORM).where(SegmentORM.id == segment_id)
        )
        segment = result.scalar_one_or_none()
        if segment is None:
            raise ValueError(f"Segment {segment_id} not found")

        config = CONTAINER_CONFIGS[service_type]
        host_port = await self._find_available_port()

        # Create and start container
        container = await asyncio.to_thread(
            partial(
                self.client.containers.run,
                image=config.image,
                detach=True,
                name=f"cdf-{service_type}-{uuid.uuid4().hex[:8]}",
                environment=config.environment,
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
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(honeypot)
        await self.db.commit()
        return honeypot

    async def stop(self, honeypot_id: str) -> HoneypotORM:
        """Stop a running honeypot container."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        if honeypot.container_id:
            container = await asyncio.to_thread(
                self.client.containers.get, honeypot.container_id
            )
            await asyncio.to_thread(container.stop)

        honeypot.status = "stopped"
        honeypot.stopped_at = datetime.now(timezone.utc)
        await self.db.commit()
        return honeypot

    async def remove(self, honeypot_id: str) -> None:
        """Stop and remove a honeypot container, delete DB record."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        if honeypot.container_id:
            try:
                container = await asyncio.to_thread(
                    self.client.containers.get, honeypot.container_id
                )
                await asyncio.to_thread(partial(container.remove, force=True))
            except docker.errors.NotFound:
                pass

        await self.db.delete(honeypot)
        await self.db.commit()

    async def get_status(self, honeypot_id: str) -> dict:
        """Get live container status for a honeypot."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        container_status = "unknown"
        if honeypot.container_id:
            try:
                container = await asyncio.to_thread(
                    self.client.containers.get, honeypot.container_id
                )
                container_status = container.status
            except docker.errors.NotFound:
                container_status = "removed"

        return {
            "honeypot_id": honeypot.id,
            "db_status": honeypot.status,
            "container_status": container_status,
        }

    async def list_all(self) -> list[HoneypotORM]:
        """List all honeypots."""
        result = await self.db.execute(select(HoneypotORM))
        return list(result.scalars().all())

    async def get_logs(self, honeypot_id: str, tail: int = 100) -> list[str]:
        """Get container logs for a honeypot."""
        result = await self.db.execute(
            select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
        )
        honeypot = result.scalar_one_or_none()
        if honeypot is None:
            raise ValueError(f"Honeypot {honeypot_id} not found")

        if not honeypot.container_id:
            return []

        container = await asyncio.to_thread(
            self.client.containers.get, honeypot.container_id
        )
        raw_logs = await asyncio.to_thread(partial(container.logs, tail=tail))
        return [line for line in raw_logs.decode("utf-8").strip().split("\n") if line]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_honeypot_manager.py -v`
Expected: All 7 PASS

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/honeypot_manager.py backend/tests/test_honeypot_manager.py
git commit -m "feat(backend): add HoneypotManager for Docker container lifecycle"
```

---

### Task 6: Segments API Router

**Files:**
- Create: `backend/app/routers/segments.py`
- Modify: `backend/app/main.py`

- [ ] **Step 1: Implement segments router**

Create `backend/app/routers/segments.py`:

```python
import docker
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.honeypot import (
    HoneypotORM,
    HoneypotResponse,
    SegmentCreate,
    SegmentORM,
    SegmentResponse,
)
from app.services.network_manager import NetworkManager

router = APIRouter(prefix="/segments", tags=["segments"])


def get_docker_client() -> docker.DockerClient:
    return docker.from_env()


@router.post("", response_model=SegmentResponse, status_code=201)
async def create_segment(
    segment: SegmentCreate,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    # Check for duplicate
    existing = await db.execute(select(SegmentORM).where(SegmentORM.id == segment.id))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail=f"Segment {segment.id} already exists")

    nm = NetworkManager(docker_client)
    network_id = await nm.create_segment_network(segment.id, segment.subnet)

    orm = SegmentORM(
        id=segment.id,
        name=segment.name,
        network_id=network_id,
        subnet=segment.subnet,
    )
    db.add(orm)
    await db.commit()
    return SegmentResponse.model_validate(orm)


@router.get("", response_model=list[SegmentResponse])
async def list_segments(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SegmentORM))
    segments = result.scalars().all()

    responses = []
    for seg in segments:
        count_result = await db.execute(
            select(func.count()).select_from(HoneypotORM).where(
                HoneypotORM.segment_id == seg.id,
                HoneypotORM.status.in_(["pending", "running"]),
            )
        )
        count = count_result.scalar()
        resp = SegmentResponse.model_validate(seg)
        resp.honeypot_count = count
        responses.append(resp)
    return responses


@router.get("/{segment_id}", response_model=dict)
async def get_segment(segment_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SegmentORM).where(SegmentORM.id == segment_id))
    seg = result.scalar_one_or_none()
    if not seg:
        raise HTTPException(status_code=404, detail="Segment not found")

    hp_result = await db.execute(
        select(HoneypotORM).where(HoneypotORM.segment_id == segment_id)
    )
    honeypots = hp_result.scalars().all()

    return {
        "segment": SegmentResponse.model_validate(seg).model_dump(),
        "honeypots": [HoneypotResponse.model_validate(h).model_dump() for h in honeypots],
    }


@router.delete("/{segment_id}", status_code=204)
async def delete_segment(
    segment_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    result = await db.execute(select(SegmentORM).where(SegmentORM.id == segment_id))
    seg = result.scalar_one_or_none()
    if not seg:
        raise HTTPException(status_code=404, detail="Segment not found")

    # Stop and remove all honeypots in segment
    from app.services.honeypot_manager import HoneypotManager
    hm = HoneypotManager(docker_client, db)
    hp_result = await db.execute(
        select(HoneypotORM).where(HoneypotORM.segment_id == segment_id)
    )
    for hp in hp_result.scalars().all():
        await hm.remove(hp.id)

    # Remove network
    nm = NetworkManager(docker_client)
    await nm.remove_segment_network(segment_id)

    await db.delete(seg)
    await db.commit()
```

- [ ] **Step 2: Update main.py with lifespan and new routers**

Replace `backend/app/main.py`:

```python
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.models.database import init_db
from app.routers import health
from app.routers import segments


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="Cyber Deception Framework",
    description="API for the Cyber Deception Framework",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(health.router, prefix="/api")
app.include_router(segments.router, prefix="/api")
```

- [ ] **Step 3: Commit**

```bash
git add backend/app/routers/segments.py backend/app/main.py
git commit -m "feat(backend): add segments API router with CRUD endpoints"
```

---

### Task 7: Honeypots API Router

**Files:**
- Create: `backend/app/routers/honeypots.py`
- Modify: `backend/app/main.py` (add router)

- [ ] **Step 1: Implement honeypots router**

Create `backend/app/routers/honeypots.py`:

```python
import docker
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.honeypot import HoneypotCreate, HoneypotORM, HoneypotResponse
from app.services.container_configs import VALID_SERVICE_TYPES
from app.services.honeypot_manager import HoneypotManager

router = APIRouter(prefix="/honeypots", tags=["honeypots"])


def get_docker_client() -> docker.DockerClient:
    return docker.from_env()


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
        honeypot = await hm.deploy(request.segment_id, request.service_type)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return HoneypotResponse.model_validate(honeypot)


@router.get("", response_model=list[HoneypotResponse])
async def list_honeypots(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(HoneypotORM))
    return [HoneypotResponse.model_validate(h) for h in result.scalars().all()]


@router.get("/{honeypot_id}", response_model=HoneypotResponse)
async def get_honeypot(honeypot_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(HoneypotORM).where(HoneypotORM.id == honeypot_id)
    )
    hp = result.scalar_one_or_none()
    if not hp:
        raise HTTPException(status_code=404, detail="Honeypot not found")
    return HoneypotResponse.model_validate(hp)


@router.get("/{honeypot_id}/logs")
async def get_honeypot_logs(
    honeypot_id: str,
    tail: int = 100,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    hm = HoneypotManager(docker_client, db)
    try:
        logs = await hm.get_logs(honeypot_id, tail=tail)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return {"honeypot_id": honeypot_id, "logs": logs}


@router.post("/{honeypot_id}/stop", response_model=HoneypotResponse)
async def stop_honeypot(
    honeypot_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    hm = HoneypotManager(docker_client, db)
    try:
        honeypot = await hm.stop(honeypot_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return HoneypotResponse.model_validate(honeypot)


@router.delete("/{honeypot_id}", status_code=204)
async def remove_honeypot(
    honeypot_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    hm = HoneypotManager(docker_client, db)
    try:
        await hm.remove(honeypot_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
```

- [ ] **Step 2: Add honeypots router to main.py**

Add to `backend/app/main.py` after the segments import:

```python
from app.routers import honeypots
```

And after the segments router:

```python
app.include_router(honeypots.router, prefix="/api")
```

- [ ] **Step 3: Commit**

```bash
git add backend/app/routers/honeypots.py backend/app/main.py
git commit -m "feat(backend): add honeypots API router with CRUD and logs"
```

---

### Task 8: Suggestions API Router

**Files:**
- Create: `backend/app/routers/suggestions.py`
- Modify: `backend/app/main.py` (add router)

- [ ] **Step 1: Implement suggestions router**

Create `backend/app/routers/suggestions.py`:

```python
import uuid
from datetime import datetime, timezone

import docker
import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.database import get_db
from app.models.honeypot import (
    DeploymentSuggestionORM,
    HoneypotResponse,
    SegmentORM,
    SuggestionResponse,
)
from app.services.honeypot_manager import HoneypotManager

router = APIRouter(prefix="/suggestions", tags=["suggestions"])


def get_docker_client() -> docker.DockerClient:
    return docker.from_env()


@router.post("/generate", response_model=list[SuggestionResponse], status_code=201)
async def generate_suggestions(db: AsyncSession = Depends(get_db)):
    """Call ML recommender with current segments, store results as pending suggestions."""
    # Get current segments
    result = await db.execute(select(SegmentORM))
    segments = result.scalars().all()
    if not segments:
        raise HTTPException(status_code=400, detail="No segments configured")

    # Build payload for ML service
    segment_payloads = [
        {
            "segment_id": seg.id,
            "honeypot_count": 0,  # Could count from DB but ML service doesn't need exact
            "production_host_count": 100,  # Placeholder — real value from network discovery
            "honeypot_coverage": 0.0,
            "attack_volume_24h": 0,
            "services_exposed": ["ssh", "http", "smb"],
        }
        for seg in segments
    ]

    # Call ML inference service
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

    # Store as pending suggestions
    suggestions = []
    for rec in recommendations[:10]:  # Top 10 recommendations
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


@router.get("", response_model=list[SuggestionResponse])
async def list_suggestions(
    status: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(DeploymentSuggestionORM)
    if status:
        query = query.where(DeploymentSuggestionORM.status == status)
    result = await db.execute(query)
    return [SuggestionResponse.model_validate(s) for s in result.scalars().all()]


@router.post("/{suggestion_id}/approve", response_model=dict)
async def approve_suggestion(
    suggestion_id: str,
    db: AsyncSession = Depends(get_db),
    docker_client: docker.DockerClient = Depends(get_docker_client),
):
    result = await db.execute(
        select(DeploymentSuggestionORM).where(DeploymentSuggestionORM.id == suggestion_id)
    )
    suggestion = result.scalar_one_or_none()
    if not suggestion:
        raise HTTPException(status_code=404, detail="Suggestion not found")
    if suggestion.status != "pending":
        raise HTTPException(status_code=409, detail=f"Suggestion is already {suggestion.status}")

    suggestion.status = "approved"
    suggestion.reviewed_at = datetime.now(timezone.utc)

    # Auto-deploy
    hm = HoneypotManager(docker_client, db)
    try:
        honeypot = await hm.deploy(suggestion.segment_id, suggestion.service_type)
        suggestion.status = "deployed"
    except ValueError as e:
        suggestion.status = "approved"  # Keep as approved if deploy fails
        await db.commit()
        raise HTTPException(status_code=400, detail=f"Deploy failed: {str(e)}")

    await db.commit()
    return {
        "suggestion": SuggestionResponse.model_validate(suggestion).model_dump(),
        "honeypot": HoneypotResponse.model_validate(honeypot).model_dump(),
    }


@router.post("/{suggestion_id}/reject", response_model=SuggestionResponse)
async def reject_suggestion(
    suggestion_id: str,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(DeploymentSuggestionORM).where(DeploymentSuggestionORM.id == suggestion_id)
    )
    suggestion = result.scalar_one_or_none()
    if not suggestion:
        raise HTTPException(status_code=404, detail="Suggestion not found")
    if suggestion.status != "pending":
        raise HTTPException(status_code=409, detail=f"Suggestion is already {suggestion.status}")

    suggestion.status = "rejected"
    suggestion.reviewed_at = datetime.now(timezone.utc)
    await db.commit()
    return SuggestionResponse.model_validate(suggestion)
```

- [ ] **Step 2: Add suggestions router to main.py**

Add to `backend/app/main.py`:

```python
from app.routers import suggestions
```

And:

```python
app.include_router(suggestions.router, prefix="/api")
```

- [ ] **Step 3: Commit**

```bash
git add backend/app/routers/suggestions.py backend/app/main.py
git commit -m "feat(backend): add suggestions API with ML recommender integration"
```

---

### Task 9: API Integration Tests

**Files:**
- Create: `backend/tests/test_honeypots_api.py`
- Create: `backend/tests/conftest.py`

- [ ] **Step 1: Create test fixtures**

Create `backend/tests/conftest.py`:

```python
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.honeypot import SegmentORM


@pytest.fixture
def mock_docker():
    """Mock Docker client that all endpoints receive."""
    client = MagicMock()
    client.networks = MagicMock()
    client.containers = MagicMock()

    # Default: network creation succeeds
    mock_network = MagicMock()
    mock_network.id = "net-test-123"
    client.networks.create.return_value = mock_network

    # Default: container creation succeeds
    mock_container = MagicMock()
    mock_container.id = "container-test-123"
    mock_container.status = "running"
    mock_container.logs.return_value = b"test log line\n"
    client.containers.run.return_value = mock_container
    client.containers.get.return_value = mock_container

    return client


@pytest_asyncio.fixture
async def db_session():
    """In-memory SQLite for tests."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session

    await engine.dispose()


@pytest.fixture
def app(db_session, mock_docker):
    """Create test app with mocked dependencies."""
    from app.main import app as real_app

    async def override_get_db():
        yield db_session

    def override_get_docker():
        return mock_docker

    real_app.dependency_overrides[get_db] = override_get_db

    # Override docker client in all routers
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker

    real_app.dependency_overrides[seg_docker] = override_get_docker
    real_app.dependency_overrides[hp_docker] = override_get_docker
    real_app.dependency_overrides[sug_docker] = override_get_docker

    yield real_app

    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
```

- [ ] **Step 2: Create API integration tests**

Create `backend/tests/test_honeypots_api.py`:

```python
from unittest.mock import patch, AsyncMock, MagicMock

import pytest


@pytest.mark.asyncio
async def test_create_segment(client):
    response = await client.post("/api/segments", json={
        "id": "seg-001",
        "name": "Test Segment",
        "subnet": "172.20.1.0/24",
    })
    assert response.status_code == 201
    data = response.json()
    assert data["id"] == "seg-001"
    assert data["name"] == "Test Segment"
    assert data["network_id"] == "net-test-123"


@pytest.mark.asyncio
async def test_create_duplicate_segment(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    response = await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1 Dup", "subnet": "172.20.1.0/24",
    })
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_list_segments(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    await client.post("/api/segments", json={
        "id": "seg-002", "name": "Seg 2", "subnet": "172.20.2.0/24",
    })
    response = await client.get("/api/segments")
    assert response.status_code == 200
    assert len(response.json()) == 2


@pytest.mark.asyncio
async def test_get_segment(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    response = await client.get("/api/segments/seg-001")
    assert response.status_code == 200
    data = response.json()
    assert data["segment"]["id"] == "seg-001"
    assert data["honeypots"] == []


@pytest.mark.asyncio
async def test_get_nonexistent_segment(client):
    response = await client.get("/api/segments/seg-999")
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_deploy_honeypot(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-001",
        "service_type": "ssh",
    })
    assert response.status_code == 201
    data = response.json()
    assert data["segment_id"] == "seg-001"
    assert data["service_type"] == "ssh"
    assert data["status"] == "running"
    assert data["container_id"] == "container-test-123"


@pytest.mark.asyncio
async def test_deploy_invalid_service_type(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-001",
        "service_type": "invalid",
    })
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_deploy_to_nonexistent_segment(client):
    response = await client.post("/api/honeypots", json={
        "segment_id": "seg-999",
        "service_type": "ssh",
    })
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_list_honeypots(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })
    response = await client.get("/api/honeypots")
    assert response.status_code == 200
    assert len(response.json()) == 1


@pytest.mark.asyncio
async def test_stop_honeypot(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    deploy_resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })
    hp_id = deploy_resp.json()["id"]

    response = await client.post(f"/api/honeypots/{hp_id}/stop")
    assert response.status_code == 200
    assert response.json()["status"] == "stopped"


@pytest.mark.asyncio
async def test_get_honeypot_logs(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    deploy_resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })
    hp_id = deploy_resp.json()["id"]

    response = await client.get(f"/api/honeypots/{hp_id}/logs")
    assert response.status_code == 200
    assert "logs" in response.json()


@pytest.mark.asyncio
async def test_remove_honeypot(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    deploy_resp = await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })
    hp_id = deploy_resp.json()["id"]

    response = await client.delete(f"/api/honeypots/{hp_id}")
    assert response.status_code == 204

    # Verify it's gone
    list_resp = await client.get("/api/honeypots")
    assert len(list_resp.json()) == 0


@pytest.mark.asyncio
async def test_delete_segment_cascades(client, mock_docker):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })
    await client.post("/api/honeypots", json={
        "segment_id": "seg-001", "service_type": "ssh",
    })

    # Mock network lookup for removal
    mock_net = MagicMock()
    mock_docker.networks.get.return_value = mock_net

    response = await client.delete("/api/segments/seg-001")
    assert response.status_code == 204

    # Verify segment and honeypots are gone
    seg_resp = await client.get("/api/segments")
    assert len(seg_resp.json()) == 0
    hp_resp = await client.get("/api/honeypots")
    assert len(hp_resp.json()) == 0


@pytest.mark.asyncio
async def test_suggestion_generate_and_approve(client, mock_docker):
    # Create a segment first
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })

    # Mock ML service response
    ml_response = [
        {
            "segment_id": "seg-001",
            "service_type": "ssh",
            "priority_score": 0.95,
            "rationale": "high attack volume; very low coverage",
        }
    ]

    with patch("app.routers.suggestions.httpx.AsyncClient") as mock_httpx:
        mock_resp = MagicMock()
        mock_resp.json.return_value = ml_response
        mock_resp.raise_for_status = MagicMock()

        mock_client_instance = AsyncMock()
        mock_client_instance.post = AsyncMock(return_value=mock_resp)
        mock_client_instance.__aenter__ = AsyncMock(return_value=mock_client_instance)
        mock_client_instance.__aexit__ = AsyncMock(return_value=False)
        mock_httpx.return_value = mock_client_instance

        gen_resp = await client.post("/api/suggestions/generate")
        assert gen_resp.status_code == 201
        suggestions = gen_resp.json()
        assert len(suggestions) == 1
        assert suggestions[0]["status"] == "pending"

    # Approve the suggestion
    sug_id = suggestions[0]["id"]
    approve_resp = await client.post(f"/api/suggestions/{sug_id}/approve")
    assert approve_resp.status_code == 200
    assert approve_resp.json()["suggestion"]["status"] == "deployed"
    assert approve_resp.json()["honeypot"]["segment_id"] == "seg-001"


@pytest.mark.asyncio
async def test_suggestion_reject(client):
    await client.post("/api/segments", json={
        "id": "seg-001", "name": "Seg 1", "subnet": "172.20.1.0/24",
    })

    ml_response = [
        {
            "segment_id": "seg-001",
            "service_type": "http",
            "priority_score": 0.5,
            "rationale": "moderate coverage gap",
        }
    ]

    with patch("app.routers.suggestions.httpx.AsyncClient") as mock_httpx:
        mock_resp = MagicMock()
        mock_resp.json.return_value = ml_response
        mock_resp.raise_for_status = MagicMock()

        mock_client_instance = AsyncMock()
        mock_client_instance.post = AsyncMock(return_value=mock_resp)
        mock_client_instance.__aenter__ = AsyncMock(return_value=mock_client_instance)
        mock_client_instance.__aexit__ = AsyncMock(return_value=False)
        mock_httpx.return_value = mock_client_instance

        await client.post("/api/suggestions/generate")

    list_resp = await client.get("/api/suggestions?status=pending")
    sug_id = list_resp.json()[0]["id"]

    reject_resp = await client.post(f"/api/suggestions/{sug_id}/reject")
    assert reject_resp.status_code == 200
    assert reject_resp.json()["status"] == "rejected"

    # Verify no honeypot was deployed
    hp_resp = await client.get("/api/honeypots")
    assert len(hp_resp.json()) == 0
```

- [ ] **Step 3: Run all backend tests**

Run: `cd backend && poetry run pytest tests/ -v`
Expected: All tests PASS

- [ ] **Step 4: Commit**

```bash
git add backend/tests/conftest.py backend/tests/test_honeypots_api.py
git commit -m "feat(backend): add API integration tests for honeypot management"
```

---

### Task 10: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add honeypot management section to CLAUDE.md**

Add after the backend structure section in CLAUDE.md, updating the backend description:

Replace the existing `/backend` section with:

```markdown
### `/backend` — FastAPI Backend
- **Stack**: Python 3.12, FastAPI, uvicorn, SQLAlchemy async, Docker SDK
- **Package manager**: Poetry
- **Entry point**: `app/main.py` — creates the FastAPI app, initializes DB, mounts routers
- **Structure**:
  - `app/routers/` — API route modules (all routes prefixed with `/api`)
    - `health.py` — health check
    - `segments.py` — network segment CRUD
    - `honeypots.py` — honeypot deployment, status, logs
    - `suggestions.py` — ML-driven deployment suggestions
  - `app/models/` — SQLAlchemy ORM models + pydantic schemas
    - `database.py` — async SQLite engine and session
    - `honeypot.py` — Honeypot, Segment, DeploymentSuggestion models
  - `app/services/` — business logic
    - `honeypot_manager.py` — Docker container lifecycle
    - `network_manager.py` — Docker bridge networks per segment
    - `container_configs.py` — Cowrie (SSH), Dionaea (SMB), Glastopf (HTTP) configs
  - `app/core/` — configuration and shared dependencies
  - `tests/` — pytest test suite
- **Run**: `cd backend && poetry run uvicorn app.main:app --reload --port 8000`
- **Test**: `cd backend && poetry run pytest`
- **Requires**: Docker daemon running for honeypot deployment
```

- [ ] **Step 2: Run full test suite**

Run: `cd backend && poetry run pytest tests/ -v`
Expected: All tests PASS

- [ ] **Step 3: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with honeypot management architecture"
```
