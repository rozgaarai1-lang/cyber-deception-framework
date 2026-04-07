# Honeypot Deployment & Management — Design Spec

## Overview

Docker-based honeypot deployment and lifecycle management integrated into the FastAPI backend. Supports three honeypot types (SSH/Cowrie, HTTP/Glastopf, SMB/Dionaea), network segment isolation via Docker bridge networks, and ML-driven deployment suggestions with human-in-the-loop approval.

## Architecture

The backend uses the Docker SDK (`docker-py`) to manage honeypot containers directly. A `HoneypotManager` service abstracts Docker operations. Each logical network segment maps to a Docker bridge network. The ML recommender's output is stored as pending suggestions that users approve/reject via the API.

```
Backend API  →  HoneypotManager  →  Docker SDK  →  Containers
                     ↑                                  ↑
              ContainerConfigs              Docker bridge networks
              (Cowrie, Dionaea,                (per segment)
               Glastopf)
                     
ML Service (8001)  →  /api/suggestions/generate  →  DeploymentSuggestion DB
                                                          ↓
                                             User approves → auto-deploy
```

Designed for local Docker now, with the `HoneypotManager` interface clean enough to swap in remote Docker hosts later (config change, not rewrite).

## Directory Structure

```
backend/
├── app/
│   ├── models/
│   │   ├── __init__.py
│   │   ├── honeypot.py            # Honeypot, Segment, DeploymentSuggestion (SQLAlchemy + pydantic)
│   │   └── database.py            # SQLite engine, async session factory
│   ├── routers/
│   │   ├── health.py              # Existing
│   │   ├── honeypots.py           # Honeypot CRUD + logs
│   │   ├── segments.py            # Segment CRUD
│   │   └── suggestions.py         # ML suggestion generate/approve/reject
│   ├── services/
│   │   ├── __init__.py
│   │   ├── honeypot_manager.py    # Docker container lifecycle
│   │   ├── container_configs.py   # Per-service-type container definitions
│   │   └── network_manager.py     # Docker bridge network per segment
│   └── core/
│       └── config.py              # Add Docker + DB settings
├── honeypot_configs/
│   ├── cowrie/
│   │   └── cowrie.cfg
│   ├── dionaea/
│   │   └── dionaea.cfg
│   └── web/
│       └── config.json
└── tests/
    ├── test_health.py             # Existing
    ├── test_honeypot_manager.py
    ├── test_network_manager.py
    └── test_honeypots_api.py
```

## Data Models

### Honeypot

Tracks a deployed honeypot container.

```python
class Honeypot(Base):
    __tablename__ = "honeypots"

    id: str                    # UUID
    container_id: str | None   # Docker container ID (None if pending)
    segment_id: str            # FK to segments
    service_type: str          # "ssh", "http", "smb"
    status: str                # "pending", "running", "stopped", "error"
    host_port: int             # Mapped port on host
    container_image: str       # e.g. "cowrie/cowrie:latest"
    created_at: datetime
    stopped_at: datetime | None
```

### Segment

A logical network segment with its own Docker bridge.

```python
class Segment(Base):
    __tablename__ = "segments"

    id: str                    # e.g. "seg-001"
    name: str                  # Human-readable name
    network_id: str | None     # Docker network ID
    subnet: str                # e.g. "172.20.0.0/24"
    honeypot_count: int        # Current count (derived or cached)
    created_at: datetime
```

### DeploymentSuggestion

ML recommender output awaiting approval.

```python
class DeploymentSuggestion(Base):
    __tablename__ = "deployment_suggestions"

    id: str                    # UUID
    segment_id: str            # FK to segments
    service_type: str          # "ssh", "http", "smb"
    priority_score: float
    rationale: str
    status: str                # "pending", "approved", "rejected", "deployed"
    created_at: datetime
    reviewed_at: datetime | None
```

### Storage

SQLite via `aiosqlite` + SQLAlchemy async ORM. Database file at `backend/data/cdf.db` (.gitignored). Tables created on startup via `Base.metadata.create_all()`.

## Service Layer

### HoneypotManager

Core abstraction over Docker container operations.

```python
class HoneypotManager:
    def __init__(self, docker_client: DockerClient, db_session_factory) -> None: ...

    async def deploy(self, segment_id: str, service_type: str) -> Honeypot:
        """
        1. Look up segment — get Docker network ID
        2. Look up container config for service_type
        3. Find next available host port (range 10000-11000)
        4. Create and start container attached to segment network
        5. Save Honeypot record to DB
        """
        ...

    async def stop(self, honeypot_id: str) -> Honeypot: ...
    async def remove(self, honeypot_id: str) -> None: ...
    async def get_status(self, honeypot_id: str) -> dict: ...
    async def list_all(self) -> list[Honeypot]: ...
    async def get_logs(self, honeypot_id: str, tail: int = 100) -> list[str]: ...
```

Docker SDK calls are synchronous — wrapped with `asyncio.to_thread()` to avoid blocking the event loop.

Port allocation: scan the `honeypots` table for used ports in 10000-11000 range, pick the lowest unused.

### NetworkManager

Manages Docker bridge networks per segment.

```python
class NetworkManager:
    def __init__(self, docker_client: DockerClient) -> None: ...

    async def create_segment_network(self, segment: Segment) -> str:
        """Create Docker bridge network named 'cdf-seg-{segment_id}' with given subnet."""
        ...

    async def remove_segment_network(self, segment_id: str) -> None: ...
    async def list_networks(self) -> list[dict]: ...
```

### ContainerConfigs

Static configuration per honeypot service type.

```python
@dataclass
class ContainerConfig:
    image: str
    internal_port: int
    environment: dict[str, str]
    volumes: dict[str, str]      # host_path_suffix: container_path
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
```

## API Endpoints

### Segments (`/api/segments`)

| Method | Path | Description |
|---|---|---|
| `POST /api/segments` | Create segment (name, subnet) — creates Docker bridge network |
| `GET /api/segments` | List all segments with honeypot counts |
| `GET /api/segments/{id}` | Segment detail + its honeypots |
| `DELETE /api/segments/{id}` | Stop all honeypots, remove network, delete segment |

### Honeypots (`/api/honeypots`)

| Method | Path | Description |
|---|---|---|
| `POST /api/honeypots` | Deploy honeypot (segment_id, service_type) |
| `GET /api/honeypots` | List all honeypots with status |
| `GET /api/honeypots/{id}` | Honeypot detail + live container status |
| `GET /api/honeypots/{id}/logs` | Container logs (query param: `tail=100`) |
| `POST /api/honeypots/{id}/stop` | Stop honeypot container |
| `DELETE /api/honeypots/{id}` | Stop + remove container, delete record |

### Suggestions (`/api/suggestions`)

| Method | Path | Description |
|---|---|---|
| `POST /api/suggestions/generate` | Call ML recommender with current segments, store as pending |
| `GET /api/suggestions` | List suggestions (filterable by status) |
| `POST /api/suggestions/{id}/approve` | Approve → triggers `HoneypotManager.deploy()` |
| `POST /api/suggestions/{id}/reject` | Mark as rejected |

The `generate` endpoint:
1. Reads current segments from DB
2. Converts to `NetworkSegment` pydantic models
3. Calls ML inference service `POST localhost:8001/predict/recommend`
4. Stores each recommendation as a `DeploymentSuggestion` with status "pending"

Approving a suggestion:
1. Updates suggestion status to "approved"
2. Calls `HoneypotManager.deploy(segment_id, service_type)`
3. On success, updates status to "deployed" and links the honeypot_id

## Networking

Each segment gets a Docker bridge network:
- Network name: `cdf-seg-{segment_id}`
- Subnet: user-provided (e.g., `172.20.1.0/24`)
- Driver: `bridge`

Honeypots attach to their segment's network. Service ports map to unique host ports in the 10000-11000 range for external accessibility.

## Dependencies (pyproject.toml additions)

```toml
docker = "^7.0"
sqlalchemy = {extras = ["asyncio"], version = "^2.0"}
aiosqlite = "^0.20"
httpx = "^0.28"    # For calling ML inference service
```

## Testing

### test_honeypot_manager.py (mocked Docker client)
- `deploy()` creates container with correct image, port mapping, and network attachment
- `stop()` calls container.stop(), updates DB status
- `remove()` calls container.remove(), deletes DB record
- `get_status()` returns correct status from container inspection
- Port allocation avoids collisions (deploy two, ports differ)
- Deploy to nonexistent segment raises error

### test_network_manager.py (mocked Docker client)
- `create_segment_network()` creates bridge with correct name and subnet config
- `remove_segment_network()` removes network
- Remove nonexistent network handles gracefully

### test_honeypots_api.py (httpx TestClient, mocked Docker + ML service)
- Segment CRUD: create, list, get, delete
- Honeypot CRUD: deploy, list, get, stop, remove, get logs
- Suggestion flow: generate (mock ML response) → list → approve → verify honeypot created
- Reject flow: generate → reject → verify no deployment
- Error cases: deploy to nonexistent segment (404), stop already-stopped (409), invalid service type (422)
- Delete segment cascades: stops honeypots, removes network

All Docker SDK calls mocked — tests don't require Docker running.
