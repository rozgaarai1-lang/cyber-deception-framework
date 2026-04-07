# Response Playbook Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a response playbook engine with YAML-defined playbooks, 4-level escalation matrix, human-in-the-loop approval workflow, and cryptographically chained audit trail.

**Architecture:** Engine runs inside the FastAPI backend as service modules. Playbooks are YAML config; actions are Python classes with a common interface. Events arrive via API or background poller. Escalation matrix gates actions by severity. Every decision persists to DB + append-only chained log file.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, aiosqlite, PyYAML, hashlib (stdlib), httpx

---

## File Map

### New files to create:
- `backend/app/models/response.py` — EventORM, ApprovalRequestORM, AuditLogORM + pydantic schemas
- `backend/app/services/audit_logger.py` — dual-persistence logger with cryptographic chaining
- `backend/app/services/action_registry.py` — Action base class + registry
- `backend/app/services/actions/__init__.py` — package init, imports all actions
- `backend/app/services/actions/log_only.py` — log-only action
- `backend/app/services/actions/deploy_honeypot.py` — deploy honeypot action
- `backend/app/services/actions/isolate_segment.py` — stub isolate action
- `backend/app/services/actions/notify_soc.py` — webhook notification action
- `backend/app/services/escalation.py` — escalation matrix + timeout handler
- `backend/app/services/playbook_engine.py` — core engine
- `backend/app/routers/events.py` — event ingest endpoints
- `backend/app/routers/approvals.py` — approval workflow endpoints
- `backend/app/routers/playbooks_api.py` — playbook list/enable/disable
- `backend/app/routers/audit.py` — audit query + chain verification
- `backend/app/playbooks/high_engagement.yml` — sample playbook
- `backend/app/playbooks/lateral_movement.yml` — sample playbook
- `backend/tests/test_audit_logger.py`
- `backend/tests/test_playbook_engine.py`
- `backend/tests/test_escalation.py`
- `backend/tests/test_response_api.py`

### Files to modify:
- `backend/pyproject.toml` — add pyyaml dependency
- `backend/app/core/config.py` — add escalation + SOC webhook settings
- `backend/app/main.py` — mount new routers, start background tasks in lifespan

---

### Task 1: Dependencies and Config Update

**Files:**
- Modify: `backend/pyproject.toml`
- Modify: `backend/app/core/config.py`

- [ ] **Step 1: Add pyyaml to pyproject.toml**

Add to `[tool.poetry.dependencies]` in `backend/pyproject.toml`:

```toml
pyyaml = "^6.0"
```

- [ ] **Step 2: Update config with escalation settings**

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

    # Escalation settings
    escalation_high_timeout: int = 300
    escalation_high_timeout_action: str = "escalate"
    escalation_critical_timeout: int = 600
    escalation_critical_timeout_action: str = "reject"

    # SOC notification
    soc_webhook_url: str = ""

    # Playbooks directory
    playbooks_dir: str = "app/playbooks"

    # Audit log file
    audit_log_file: str = "data/audit_chain.jsonl"

    # Engine polling interval (seconds)
    engine_poll_interval: int = 30
    approval_check_interval: int = 10

    class Config:
        env_file = ".env"


settings = Settings()
```

- [ ] **Step 3: Install dependencies**

Run: `cd backend && poetry add pyyaml`

- [ ] **Step 4: Commit**

```bash
git add backend/pyproject.toml backend/app/core/config.py
git commit -m "chore(backend): add pyyaml dependency and escalation config settings"
```

---

### Task 2: Response Data Models

**Files:**
- Create: `backend/app/models/response.py`

- [ ] **Step 1: Create ORM models and pydantic schemas**

Create `backend/app/models/response.py`:

```python
import json
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String

from app.models.database import Base

VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_ESCALATION_LEVELS = {"low", "medium", "high", "critical"}
VALID_APPROVAL_STATUSES = {"pending", "approved", "rejected", "timed_out", "escalated"}
VALID_DECISIONS = {"auto_executed", "approved", "rejected", "timed_out", "escalated", "overridden"}


# --- SQLAlchemy ORM Models ---

class EventORM(Base):
    __tablename__ = "events"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    event_type = Column(String, nullable=False)
    source = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    payload = Column(String, nullable=False, default="{}")
    processed = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ApprovalRequestORM(Base):
    __tablename__ = "approval_requests"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    playbook_id = Column(String, nullable=False)
    action_type = Column(String, nullable=False)
    escalation_level = Column(String, nullable=False)
    target = Column(String, nullable=False)
    context = Column(String, nullable=False, default="{}")
    status = Column(String, nullable=False, default="pending")
    required_approvals = Column(Integer, nullable=False, default=1)
    current_approvals = Column(Integer, nullable=False, default=0)
    approved_by = Column(String, nullable=False, default="[]")
    timeout_seconds = Column(Integer, nullable=False)
    timeout_action = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime, nullable=False)
    resolved_at = Column(DateTime, nullable=True)


class AuditLogORM(Base):
    __tablename__ = "audit_log"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    playbook_id = Column(String, nullable=False)
    action_type = Column(String, nullable=False)
    escalation_level = Column(String, nullable=False)
    decision = Column(String, nullable=False)
    approved_by = Column(String, nullable=True)
    target = Column(String, nullable=False)
    details = Column(String, nullable=False, default="{}")
    previous_hash = Column(String, nullable=False)
    entry_hash = Column(String, nullable=False)


# --- Pydantic Schemas ---

class EventCreate(PydanticBase):
    event_type: str
    source: str
    severity: str
    payload: dict

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v: str) -> str:
        if v not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of {VALID_SEVERITIES}")
        return v


class EventResponse(PydanticBase):
    id: str
    event_type: str
    source: str
    severity: str
    payload: dict
    processed: bool
    created_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("payload", mode="before")
    @classmethod
    def parse_payload(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class ApprovalResponse(PydanticBase):
    id: str
    playbook_id: str
    action_type: str
    escalation_level: str
    target: str
    context: dict
    status: str
    required_approvals: int
    current_approvals: int
    approved_by: list[str]
    timeout_seconds: int
    timeout_action: str
    created_at: datetime
    expires_at: datetime
    resolved_at: datetime | None

    model_config = {"from_attributes": True}

    @field_validator("context", mode="before")
    @classmethod
    def parse_context(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v

    @field_validator("approved_by", mode="before")
    @classmethod
    def parse_approved_by(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class ApproveRequest(PydanticBase):
    approver_id: str


class RejectRequest(PydanticBase):
    approver_id: str
    reason: str


class OverrideRequest(PydanticBase):
    commander_id: str
    decision: str
    reason: str

    @field_validator("decision")
    @classmethod
    def validate_decision(cls, v: str) -> str:
        if v not in {"approve", "reject"}:
            raise ValueError("decision must be 'approve' or 'reject'")
        return v


class AuditEntryResponse(PydanticBase):
    id: str
    timestamp: datetime
    playbook_id: str
    action_type: str
    escalation_level: str
    decision: str
    approved_by: str | None
    target: str
    details: dict
    entry_hash: str

    model_config = {"from_attributes": True}

    @field_validator("details", mode="before")
    @classmethod
    def parse_details(cls, v):
        if isinstance(v, str):
            return json.loads(v)
        return v


class ChainVerificationResponse(PydanticBase):
    total_entries: int
    valid_entries: int
    chain_intact: bool
    first_break_index: int | None
    db_file_consistent: bool
```

- [ ] **Step 2: Commit**

```bash
git add backend/app/models/response.py
git commit -m "feat(backend): add response engine ORM models and pydantic schemas"
```

---

### Task 3: Audit Logger with Cryptographic Chaining

**Files:**
- Create: `backend/app/services/audit_logger.py`
- Create: `backend/tests/test_audit_logger.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_audit_logger.py`:

```python
import json
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.services.audit_logger import AuditLogger


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def audit_file(tmp_path: Path) -> Path:
    return tmp_path / "audit_chain.jsonl"


@pytest_asyncio.fixture
async def logger(db_session, audit_file):
    return AuditLogger(db_session, audit_file)


@pytest.mark.asyncio
async def test_write_entry_creates_genesis(logger, audit_file):
    await logger.log(
        playbook_id="pb-1",
        action_type="log_only",
        escalation_level="low",
        decision="auto_executed",
        target="seg-001",
        details={"message": "test"},
    )

    entries = await logger.get_all()
    assert len(entries) == 1
    assert entries[0].previous_hash == "0" * 64
    assert len(entries[0].entry_hash) == 64

    # File should also have one line
    lines = audit_file.read_text().strip().split("\n")
    assert len(lines) == 1


@pytest.mark.asyncio
async def test_chain_links_correctly(logger, audit_file):
    await logger.log("pb-1", "log_only", "low", "auto_executed", "seg-001", {})
    await logger.log("pb-1", "notify_soc", "medium", "auto_executed", "seg-001", {})

    entries = await logger.get_all()
    assert entries[1].previous_hash == entries[0].entry_hash


@pytest.mark.asyncio
async def test_verify_intact_chain(logger, audit_file):
    for i in range(5):
        await logger.log("pb-1", "log_only", "low", "auto_executed", f"target-{i}", {})

    result = await logger.verify(audit_file)
    assert result["chain_intact"] is True
    assert result["total_entries"] == 5
    assert result["valid_entries"] == 5
    assert result["first_break_index"] is None


@pytest.mark.asyncio
async def test_verify_detects_file_tamper(logger, audit_file):
    await logger.log("pb-1", "log_only", "low", "auto_executed", "seg-001", {})
    await logger.log("pb-1", "log_only", "low", "auto_executed", "seg-002", {})

    # Tamper with file
    lines = audit_file.read_text().strip().split("\n")
    entry = json.loads(lines[0])
    entry["target"] = "TAMPERED"
    lines[0] = json.dumps(entry)
    audit_file.write_text("\n".join(lines) + "\n")

    result = await logger.verify(audit_file)
    assert result["chain_intact"] is False
    assert result["first_break_index"] == 0


@pytest.mark.asyncio
async def test_db_and_file_stay_in_sync(logger, audit_file):
    await logger.log("pb-1", "log_only", "low", "auto_executed", "seg-001", {"x": 1})

    db_entries = await logger.get_all()
    file_lines = audit_file.read_text().strip().split("\n")
    file_entry = json.loads(file_lines[0])

    assert db_entries[0].entry_hash == file_entry["entry_hash"]
    assert db_entries[0].target == file_entry["target"]
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_audit_logger.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement AuditLogger**

Create `backend/app/services/audit_logger.py`:

```python
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.response import AuditLogORM


class AuditLogger:
    """Dual-persistence audit logger with cryptographic chaining."""

    def __init__(self, db_session: AsyncSession, audit_file_path: Path) -> None:
        self.db = db_session
        self.file_path = audit_file_path

    def _compute_hash(
        self,
        timestamp: str,
        playbook_id: str,
        action_type: str,
        decision: str,
        target: str,
        details: str,
        previous_hash: str,
    ) -> str:
        content = f"{timestamp}{playbook_id}{action_type}{decision}{target}{details}{previous_hash}"
        return hashlib.sha256(content.encode()).hexdigest()

    async def _get_last_hash(self) -> str:
        result = await self.db.execute(
            select(AuditLogORM).order_by(AuditLogORM.timestamp.desc()).limit(1)
        )
        last = result.scalar_one_or_none()
        if last is None:
            return "0" * 64
        return last.entry_hash

    async def log(
        self,
        playbook_id: str,
        action_type: str,
        escalation_level: str,
        decision: str,
        target: str,
        details: dict,
        approved_by: str | None = None,
    ) -> AuditLogORM:
        now = datetime.now(timezone.utc)
        timestamp_str = now.isoformat()
        details_str = json.dumps(details, sort_keys=True)
        previous_hash = await self._get_last_hash()

        entry_hash = self._compute_hash(
            timestamp_str, playbook_id, action_type, decision,
            target, details_str, previous_hash,
        )

        entry = AuditLogORM(
            id=str(uuid.uuid4()),
            timestamp=now,
            playbook_id=playbook_id,
            action_type=action_type,
            escalation_level=escalation_level,
            decision=decision,
            approved_by=approved_by,
            target=target,
            details=details_str,
            previous_hash=previous_hash,
            entry_hash=entry_hash,
        )
        self.db.add(entry)
        await self.db.commit()

        # Append to file
        file_entry = {
            "id": entry.id,
            "timestamp": timestamp_str,
            "playbook_id": playbook_id,
            "action_type": action_type,
            "escalation_level": escalation_level,
            "decision": decision,
            "approved_by": approved_by,
            "target": target,
            "details": details_str,
            "previous_hash": previous_hash,
            "entry_hash": entry_hash,
        }
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.file_path, "a") as f:
            f.write(json.dumps(file_entry) + "\n")
            f.flush()

        return entry

    async def get_all(self) -> list[AuditLogORM]:
        result = await self.db.execute(
            select(AuditLogORM).order_by(AuditLogORM.timestamp.asc())
        )
        return list(result.scalars().all())

    async def verify(self, audit_file_path: Path | None = None) -> dict:
        file_path = audit_file_path or self.file_path

        if not file_path.exists():
            return {
                "total_entries": 0,
                "valid_entries": 0,
                "chain_intact": True,
                "first_break_index": None,
                "db_file_consistent": True,
            }

        lines = file_path.read_text().strip().split("\n")
        db_entries = await self.get_all()

        total = len(lines)
        valid = 0
        first_break = None
        expected_prev = "0" * 64

        for i, line in enumerate(lines):
            entry = json.loads(line)
            recomputed = self._compute_hash(
                entry["timestamp"],
                entry["playbook_id"],
                entry["action_type"],
                entry["decision"],
                entry["target"],
                entry["details"],
                expected_prev,
            )

            if recomputed == entry["entry_hash"] and entry["previous_hash"] == expected_prev:
                valid += 1
                expected_prev = entry["entry_hash"]
            else:
                if first_break is None:
                    first_break = i
                expected_prev = entry["entry_hash"]

        # Cross-check DB vs file
        db_consistent = True
        db_hashes = {e.id: e.entry_hash for e in db_entries}
        for line in lines:
            entry = json.loads(line)
            if entry["id"] in db_hashes:
                if db_hashes[entry["id"]] != entry["entry_hash"]:
                    db_consistent = False
                    break

        return {
            "total_entries": total,
            "valid_entries": valid,
            "chain_intact": first_break is None,
            "first_break_index": first_break,
            "db_file_consistent": db_consistent,
        }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_audit_logger.py -v`
Expected: All 5 PASS

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/audit_logger.py backend/tests/test_audit_logger.py
git commit -m "feat(backend): add audit logger with cryptographic chaining"
```

---

### Task 4: Action Registry and Base Actions

**Files:**
- Create: `backend/app/services/action_registry.py`
- Create: `backend/app/services/actions/__init__.py`
- Create: `backend/app/services/actions/log_only.py`
- Create: `backend/app/services/actions/deploy_honeypot.py`
- Create: `backend/app/services/actions/isolate_segment.py`
- Create: `backend/app/services/actions/notify_soc.py`

- [ ] **Step 1: Create action registry and base class**

Create `backend/app/services/action_registry.py`:

```python
from abc import ABC, abstractmethod


class Action(ABC):
    """Base class for all playbook actions."""

    action_type: str = ""

    @abstractmethod
    async def validate(self, params: dict, context: dict) -> bool:
        """Check if action can execute."""
        ...

    @abstractmethod
    async def execute(self, params: dict, context: dict) -> dict:
        """Execute the action. Returns result dict for audit log."""
        ...

    async def rollback(self, params: dict, context: dict) -> None:
        """Undo the action if possible (best-effort). Default: no-op."""
        pass


ACTION_REGISTRY: dict[str, type[Action]] = {}


def register_action(cls: type[Action]) -> type[Action]:
    """Decorator to register an action class."""
    ACTION_REGISTRY[cls.action_type] = cls
    return cls
```

- [ ] **Step 2: Create log_only action**

Create `backend/app/services/actions/log_only.py`:

```python
from app.services.action_registry import Action, register_action


@register_action
class LogOnlyAction(Action):
    action_type = "log_only"

    async def validate(self, params: dict, context: dict) -> bool:
        return True

    async def execute(self, params: dict, context: dict) -> dict:
        message = params.get("message", "No message")
        return {"status": "logged", "message": message}
```

- [ ] **Step 3: Create deploy_honeypot action**

Create `backend/app/services/actions/deploy_honeypot.py`:

```python
from app.services.action_registry import Action, register_action


@register_action
class DeployHoneypotAction(Action):
    action_type = "deploy_honeypot"

    async def validate(self, params: dict, context: dict) -> bool:
        return "segment_id" in params and "service_type" in params

    async def execute(self, params: dict, context: dict) -> dict:
        # Uses HoneypotManager from context if available, otherwise stub
        manager = context.get("honeypot_manager")
        if manager:
            honeypot = await manager.deploy(params["segment_id"], params["service_type"])
            return {
                "status": "deployed",
                "honeypot_id": honeypot.id,
                "segment_id": params["segment_id"],
                "service_type": params["service_type"],
            }
        return {
            "status": "stub",
            "message": f"Would deploy {params['service_type']} to {params['segment_id']}",
        }

    async def rollback(self, params: dict, context: dict) -> None:
        manager = context.get("honeypot_manager")
        honeypot_id = context.get("last_result", {}).get("honeypot_id")
        if manager and honeypot_id:
            await manager.remove(honeypot_id)
```

- [ ] **Step 4: Create isolate_segment action (stub)**

Create `backend/app/services/actions/isolate_segment.py`:

```python
from app.services.action_registry import Action, register_action


@register_action
class IsolateSegmentAction(Action):
    action_type = "isolate_segment"

    async def validate(self, params: dict, context: dict) -> bool:
        return "segment_id" in params

    async def execute(self, params: dict, context: dict) -> dict:
        # Stub — real network isolation in sub-project 2
        return {
            "status": "stub",
            "message": f"Would isolate segment {params['segment_id']}",
            "segment_id": params["segment_id"],
        }
```

- [ ] **Step 5: Create notify_soc action**

Create `backend/app/services/actions/notify_soc.py`:

```python
import httpx

from app.services.action_registry import Action, register_action


@register_action
class NotifySOCAction(Action):
    action_type = "notify_soc"

    async def validate(self, params: dict, context: dict) -> bool:
        return "webhook_url" in params or context.get("soc_webhook_url")

    async def execute(self, params: dict, context: dict) -> dict:
        webhook_url = params.get("webhook_url") or context.get("soc_webhook_url", "")
        if not webhook_url:
            return {"status": "skipped", "message": "No webhook URL configured"}

        payload = {
            "priority": params.get("priority", "medium"),
            "event": context.get("event", {}),
            "playbook_id": context.get("playbook_id", "unknown"),
            "message": params.get("message", "SOC notification from Cyber Deception Framework"),
        }

        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(webhook_url, json=payload, timeout=10.0)
                return {
                    "status": "sent",
                    "webhook_url": webhook_url,
                    "http_status": response.status_code,
                }
        except httpx.HTTPError as e:
            return {"status": "failed", "error": str(e)}
```

- [ ] **Step 6: Create actions package init**

Create `backend/app/services/actions/__init__.py`:

```python
"""Playbook action implementations. Importing this package registers all actions."""

from app.services.actions.log_only import LogOnlyAction
from app.services.actions.deploy_honeypot import DeployHoneypotAction
from app.services.actions.isolate_segment import IsolateSegmentAction
from app.services.actions.notify_soc import NotifySOCAction

__all__ = [
    "LogOnlyAction",
    "DeployHoneypotAction",
    "IsolateSegmentAction",
    "NotifySOCAction",
]
```

- [ ] **Step 7: Commit**

```bash
git add backend/app/services/action_registry.py backend/app/services/actions/
git commit -m "feat(backend): add action registry and initial action implementations"
```

---

### Task 5: Playbook Engine Core

**Files:**
- Create: `backend/app/services/playbook_engine.py`
- Create: `backend/tests/test_playbook_engine.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_playbook_engine.py`:

```python
import pytest
import pytest_asyncio
from pathlib import Path
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from unittest.mock import AsyncMock, MagicMock

from app.models.database import Base
from app.services.playbook_engine import PlaybookEngine
from app.services.audit_logger import AuditLogger


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def audit_file(tmp_path: Path) -> Path:
    return tmp_path / "audit_chain.jsonl"


@pytest.fixture
def playbook_dir(tmp_path: Path) -> Path:
    d = tmp_path / "playbooks"
    d.mkdir()

    (d / "test_playbook.yml").write_text("""
id: test_playbook
name: "Test Playbook"
description: "For testing"
enabled: true
trigger:
  event_type: "engagement_threshold"
  conditions:
    - field: "payload.interactions_24h"
      operator: "gte"
      value: 50
actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "Test triggered on {source}"
""")

    (d / "disabled_playbook.yml").write_text("""
id: disabled_playbook
name: "Disabled"
description: "Should not fire"
enabled: false
trigger:
  event_type: "engagement_threshold"
  conditions: []
actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "Should not appear"
""")
    return d


@pytest_asyncio.fixture
async def engine(db_session, audit_file, playbook_dir):
    logger = AuditLogger(db_session, audit_file)
    eng = PlaybookEngine(db_session, logger, playbook_dir)
    eng.load_playbooks()
    return eng


@pytest.mark.asyncio
async def test_load_playbooks(engine):
    assert "test_playbook" in engine.playbooks
    assert "disabled_playbook" in engine.playbooks


@pytest.mark.asyncio
async def test_event_matches_playbook(engine):
    event = {
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    }
    results = await engine.process_event(event)
    assert len(results) == 1
    assert results[0]["playbook_id"] == "test_playbook"


@pytest.mark.asyncio
async def test_event_no_match(engine):
    event = {
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "low",
        "payload": {"interactions_24h": 10, "unique_attackers_24h": 1},
    }
    results = await engine.process_event(event)
    assert len(results) == 0


@pytest.mark.asyncio
async def test_disabled_playbook_skipped(engine):
    event = {
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 100, "unique_attackers_24h": 10},
    }
    results = await engine.process_event(event)
    playbook_ids = [r["playbook_id"] for r in results]
    assert "disabled_playbook" not in playbook_ids


@pytest.mark.asyncio
async def test_template_variables_resolved(engine, audit_file):
    event = {
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    }
    await engine.process_event(event)

    # Check audit log for resolved template
    entries = await engine.audit_logger.get_all()
    assert len(entries) == 1
    assert "hp-001" in entries[0].details
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_playbook_engine.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement PlaybookEngine**

Create `backend/app/services/playbook_engine.py`:

```python
import json
import re
from pathlib import Path

import yaml
from sqlalchemy.ext.asyncio import AsyncSession

import app.services.actions  # noqa: F401 — registers all actions
from app.services.action_registry import ACTION_REGISTRY
from app.services.audit_logger import AuditLogger
from app.core.config import settings


class PlaybookEngine:
    """Core engine that loads playbooks, evaluates triggers, and orchestrates actions."""

    def __init__(
        self,
        db_session: AsyncSession,
        audit_logger: AuditLogger,
        playbooks_dir: Path | None = None,
    ) -> None:
        self.db = db_session
        self.audit_logger = audit_logger
        self.playbooks_dir = playbooks_dir or Path(settings.playbooks_dir)
        self.playbooks: dict[str, dict] = {}

    def load_playbooks(self) -> None:
        """Load all YAML playbook files from the playbooks directory."""
        self.playbooks.clear()
        if not self.playbooks_dir.exists():
            return
        for path in self.playbooks_dir.glob("*.yml"):
            with open(path) as f:
                pb = yaml.safe_load(f)
            if pb and "id" in pb:
                self.playbooks[pb["id"]] = pb

    def _evaluate_condition(self, condition: dict, event: dict) -> bool:
        """Evaluate a single trigger condition against an event."""
        field_path = condition["field"]
        operator = condition["operator"]
        expected = condition["value"]

        # Resolve dotted field path (e.g., "payload.interactions_24h")
        value = event
        for part in field_path.split("."):
            if isinstance(value, dict):
                value = value.get(part)
            else:
                return False
            if value is None:
                return False

        if operator == "eq":
            return value == expected
        elif operator == "neq":
            return value != expected
        elif operator == "gt":
            return value > expected
        elif operator == "gte":
            return value >= expected
        elif operator == "lt":
            return value < expected
        elif operator == "lte":
            return value <= expected
        elif operator == "in":
            return value in expected
        elif operator == "contains":
            return expected in value
        return False

    def _matches_trigger(self, playbook: dict, event: dict) -> bool:
        """Check if an event matches a playbook's trigger."""
        trigger = playbook.get("trigger", {})

        if trigger.get("event_type") != event.get("event_type"):
            return False

        conditions = trigger.get("conditions", [])
        return all(self._evaluate_condition(c, event) for c in conditions)

    def _resolve_template(self, value: str, event: dict) -> str:
        """Resolve {variable} placeholders in action params."""
        if not isinstance(value, str):
            return value

        def replacer(match):
            var = match.group(1)
            if var == "source":
                return event.get("source", "")
            elif var == "source_segment":
                return event.get("source", "").rsplit("-", 1)[0] if event.get("source") else ""
            elif var == "event_type":
                return event.get("event_type", "")
            elif var == "severity":
                return event.get("severity", "")
            elif var.startswith("payload."):
                key = var[len("payload."):]
                return str(event.get("payload", {}).get(key, ""))
            elif var.startswith("config."):
                key = var[len("config."):]
                return str(getattr(settings, key, ""))
            return match.group(0)

        return re.sub(r"\{(\w+(?:\.\w+)*)\}", replacer, value)

    def _resolve_params(self, params: dict, event: dict) -> dict:
        """Resolve all template variables in an action's params."""
        resolved = {}
        for k, v in params.items():
            resolved[k] = self._resolve_template(v, event) if isinstance(v, str) else v
        return resolved

    async def _execute_action(self, action_def: dict, event: dict, playbook_id: str) -> dict | None:
        """Execute a single action if its escalation level allows auto-execution."""
        action_type = action_def["type"]
        escalation = action_def.get("escalation", "low")
        params = self._resolve_params(action_def.get("params", {}), event)

        action_cls = ACTION_REGISTRY.get(action_type)
        if not action_cls:
            return None

        # Only auto-execute low and medium
        if escalation in ("low", "medium"):
            action = action_cls()
            if await action.validate(params, {"event": event}):
                result = await action.execute(params, {"event": event})
                await self.audit_logger.log(
                    playbook_id=playbook_id,
                    action_type=action_type,
                    escalation_level=escalation,
                    decision="auto_executed",
                    target=params.get("segment_id", params.get("target", event.get("source", "unknown"))),
                    details={"params": params, "result": result, "event": event},
                )
                return result
        # High/critical handled by escalation module (Task 6)
        return {"status": "requires_approval", "escalation": escalation}

    async def process_event(self, event: dict) -> list[dict]:
        """Evaluate all playbooks against an event, execute matching ones."""
        results = []
        for pb_id, playbook in self.playbooks.items():
            if not playbook.get("enabled", True):
                continue
            if self._matches_trigger(playbook, event):
                action_results = []
                for action_def in playbook.get("actions", []):
                    result = await self._execute_action(action_def, event, pb_id)
                    if result:
                        action_results.append(result)
                results.append({
                    "playbook_id": pb_id,
                    "actions_executed": action_results,
                })
        return results
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_playbook_engine.py -v`
Expected: All 5 PASS

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/playbook_engine.py backend/tests/test_playbook_engine.py
git commit -m "feat(backend): add playbook engine with YAML loading and trigger evaluation"
```

---

### Task 6: Escalation Matrix and Approval Handling

**Files:**
- Create: `backend/app/services/escalation.py`
- Create: `backend/tests/test_escalation.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_escalation.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.response import ApprovalRequestORM
from app.services.audit_logger import AuditLogger
from app.services.escalation import EscalationManager


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def audit_file(tmp_path: Path) -> Path:
    return tmp_path / "audit_chain.jsonl"


@pytest_asyncio.fixture
async def escalation(db_session, audit_file):
    logger = AuditLogger(db_session, audit_file)
    return EscalationManager(db_session, logger)


@pytest.mark.asyncio
async def test_low_does_not_require_approval(escalation):
    assert escalation.requires_approval("low") is False


@pytest.mark.asyncio
async def test_medium_does_not_require_approval(escalation):
    assert escalation.requires_approval("medium") is False


@pytest.mark.asyncio
async def test_high_requires_approval(escalation):
    assert escalation.requires_approval("high") is True


@pytest.mark.asyncio
async def test_critical_requires_approval(escalation):
    assert escalation.requires_approval("critical") is True


@pytest.mark.asyncio
async def test_create_high_approval(escalation, db_session):
    approval = await escalation.create_approval(
        playbook_id="pb-1",
        action_type="isolate_segment",
        escalation_level="high",
        target="seg-001",
        context={"event": {"source": "hp-001"}},
        remaining_actions=[],
    )
    assert approval.required_approvals == 1
    assert approval.status == "pending"
    assert approval.timeout_action == "escalate"


@pytest.mark.asyncio
async def test_create_critical_approval(escalation, db_session):
    approval = await escalation.create_approval(
        playbook_id="pb-1",
        action_type="isolate_segment",
        escalation_level="critical",
        target="seg-001",
        context={},
        remaining_actions=[],
    )
    assert approval.required_approvals == 2
    assert approval.timeout_action == "reject"


@pytest.mark.asyncio
async def test_approve_high(escalation, db_session):
    approval = await escalation.create_approval(
        "pb-1", "isolate_segment", "high", "seg-001", {}, []
    )
    result = await escalation.approve(approval.id, "user-1")
    assert result.status == "approved"
    assert result.current_approvals == 1


@pytest.mark.asyncio
async def test_reject(escalation, db_session):
    approval = await escalation.create_approval(
        "pb-1", "isolate_segment", "high", "seg-001", {}, []
    )
    result = await escalation.reject(approval.id, "user-1", "Not appropriate")
    assert result.status == "rejected"


@pytest.mark.asyncio
async def test_dual_approval_critical(escalation, db_session):
    approval = await escalation.create_approval(
        "pb-1", "isolate_segment", "critical", "seg-001", {}, []
    )
    # First approval
    result = await escalation.approve(approval.id, "user-1")
    assert result.status == "pending"
    assert result.current_approvals == 1

    # Second approval
    result = await escalation.approve(approval.id, "user-2")
    assert result.status == "approved"
    assert result.current_approvals == 2


@pytest.mark.asyncio
async def test_commander_override_approve(escalation, db_session):
    approval = await escalation.create_approval(
        "pb-1", "isolate_segment", "critical", "seg-001", {}, []
    )
    result = await escalation.override(approval.id, "commander-1", "approve", "Urgent")
    assert result.status == "approved"


@pytest.mark.asyncio
async def test_commander_override_reject(escalation, db_session):
    approval = await escalation.create_approval(
        "pb-1", "isolate_segment", "high", "seg-001", {}, []
    )
    result = await escalation.override(approval.id, "commander-1", "reject", "Not needed")
    assert result.status == "rejected"


@pytest.mark.asyncio
async def test_check_timeouts_escalate(escalation, db_session):
    approval = await escalation.create_approval(
        "pb-1", "isolate_segment", "high", "seg-001", {}, []
    )
    # Manually set expires_at to the past
    approval.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    await db_session.commit()

    await escalation.check_timeouts()

    result = await db_session.execute(
        select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval.id)
    )
    original = result.scalar_one()
    assert original.status == "timed_out"

    # Should have created a new critical-level approval
    all_result = await db_session.execute(
        select(ApprovalRequestORM).where(ApprovalRequestORM.status == "pending")
    )
    escalated = all_result.scalars().all()
    assert len(escalated) == 1
    assert escalated[0].escalation_level == "critical"


@pytest.mark.asyncio
async def test_check_timeouts_reject(escalation, db_session):
    approval = await escalation.create_approval(
        "pb-1", "isolate_segment", "critical", "seg-001", {}, []
    )
    approval.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    await db_session.commit()

    await escalation.check_timeouts()

    result = await db_session.execute(
        select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval.id)
    )
    updated = result.scalar_one()
    assert updated.status == "timed_out"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_escalation.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement EscalationManager**

Create `backend/app/services/escalation.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.response import ApprovalRequestORM
from app.services.audit_logger import AuditLogger

ESCALATION_CONFIG = {
    "low": {"requires_approval": False},
    "medium": {"requires_approval": False},
    "high": {
        "requires_approval": True,
        "required_approvals": 1,
        "timeout_seconds": settings.escalation_high_timeout,
        "timeout_action": settings.escalation_high_timeout_action,
    },
    "critical": {
        "requires_approval": True,
        "required_approvals": 2,
        "timeout_seconds": settings.escalation_critical_timeout,
        "timeout_action": settings.escalation_critical_timeout_action,
    },
}


class EscalationManager:
    """Manages escalation matrix, approval workflow, and timeouts."""

    def __init__(self, db_session: AsyncSession, audit_logger: AuditLogger) -> None:
        self.db = db_session
        self.audit_logger = audit_logger

    def requires_approval(self, escalation_level: str) -> bool:
        config = ESCALATION_CONFIG.get(escalation_level, {})
        return config.get("requires_approval", False)

    async def create_approval(
        self,
        playbook_id: str,
        action_type: str,
        escalation_level: str,
        target: str,
        context: dict,
        remaining_actions: list,
    ) -> ApprovalRequestORM:
        config = ESCALATION_CONFIG[escalation_level]
        timeout = config["timeout_seconds"]
        now = datetime.now(timezone.utc)

        full_context = {**context, "remaining_actions": remaining_actions}

        approval = ApprovalRequestORM(
            id=str(uuid.uuid4()),
            playbook_id=playbook_id,
            action_type=action_type,
            escalation_level=escalation_level,
            target=target,
            context=json.dumps(full_context),
            status="pending",
            required_approvals=config["required_approvals"],
            current_approvals=0,
            approved_by=json.dumps([]),
            timeout_seconds=timeout,
            timeout_action=config["timeout_action"],
            created_at=now,
            expires_at=now + timedelta(seconds=timeout),
        )
        self.db.add(approval)
        await self.db.commit()
        return approval

    async def approve(self, approval_id: str, approver_id: str) -> ApprovalRequestORM:
        result = await self.db.execute(
            select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval_id)
        )
        approval = result.scalar_one()

        approvers = json.loads(approval.approved_by)
        approvers.append(approver_id)
        approval.approved_by = json.dumps(approvers)
        approval.current_approvals += 1

        if approval.current_approvals >= approval.required_approvals:
            approval.status = "approved"
            approval.resolved_at = datetime.now(timezone.utc)
            await self.audit_logger.log(
                playbook_id=approval.playbook_id,
                action_type=approval.action_type,
                escalation_level=approval.escalation_level,
                decision="approved",
                target=approval.target,
                details={"approved_by": approvers},
                approved_by=approver_id,
            )

        await self.db.commit()
        return approval

    async def reject(self, approval_id: str, approver_id: str, reason: str) -> ApprovalRequestORM:
        result = await self.db.execute(
            select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval_id)
        )
        approval = result.scalar_one()
        approval.status = "rejected"
        approval.resolved_at = datetime.now(timezone.utc)

        await self.audit_logger.log(
            playbook_id=approval.playbook_id,
            action_type=approval.action_type,
            escalation_level=approval.escalation_level,
            decision="rejected",
            target=approval.target,
            details={"rejected_by": approver_id, "reason": reason},
        )

        await self.db.commit()
        return approval

    async def override(
        self, approval_id: str, commander_id: str, decision: str, reason: str,
    ) -> ApprovalRequestORM:
        result = await self.db.execute(
            select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval_id)
        )
        approval = result.scalar_one()

        if decision == "approve":
            approval.status = "approved"
        else:
            approval.status = "rejected"
        approval.resolved_at = datetime.now(timezone.utc)

        await self.audit_logger.log(
            playbook_id=approval.playbook_id,
            action_type=approval.action_type,
            escalation_level=approval.escalation_level,
            decision="overridden",
            target=approval.target,
            details={
                "commander_id": commander_id,
                "override_decision": decision,
                "reason": reason,
            },
            approved_by=commander_id,
        )

        await self.db.commit()
        return approval

    async def check_timeouts(self) -> None:
        """Check for expired approval requests and apply timeout policy."""
        now = datetime.now(timezone.utc)
        result = await self.db.execute(
            select(ApprovalRequestORM).where(
                ApprovalRequestORM.status == "pending",
                ApprovalRequestORM.expires_at < now,
            )
        )

        for approval in result.scalars().all():
            approval.status = "timed_out"
            approval.resolved_at = now

            await self.audit_logger.log(
                playbook_id=approval.playbook_id,
                action_type=approval.action_type,
                escalation_level=approval.escalation_level,
                decision="timed_out",
                target=approval.target,
                details={"timeout_action": approval.timeout_action},
            )

            if approval.timeout_action == "escalate" and approval.escalation_level == "high":
                context = json.loads(approval.context)
                await self.create_approval(
                    playbook_id=approval.playbook_id,
                    action_type=approval.action_type,
                    escalation_level="critical",
                    target=approval.target,
                    context=context,
                    remaining_actions=context.get("remaining_actions", []),
                )

        await self.db.commit()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_escalation.py -v`
Expected: All 13 PASS

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/escalation.py backend/tests/test_escalation.py
git commit -m "feat(backend): add escalation matrix with dual-approval and timeout handling"
```

---

### Task 7: Events API Router

**Files:**
- Create: `backend/app/routers/events.py`

- [ ] **Step 1: Implement events router**

Create `backend/app/routers/events.py`:

```python
import json
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.database import get_db
from app.models.response import EventCreate, EventORM, EventResponse
from app.services.audit_logger import AuditLogger
from app.services.playbook_engine import PlaybookEngine

router = APIRouter(prefix="/events", tags=["events"])


@router.post("", response_model=EventResponse, status_code=201)
async def ingest_event(
    event: EventCreate,
    db: AsyncSession = Depends(get_db),
):
    orm = EventORM(
        id=str(uuid.uuid4()),
        event_type=event.event_type,
        source=event.source,
        severity=event.severity,
        payload=json.dumps(event.payload),
        processed=False,
    )
    db.add(orm)
    await db.commit()

    # Process event through engine
    audit_file = Path(settings.audit_log_file)
    logger = AuditLogger(db, audit_file)
    engine = PlaybookEngine(db, logger)
    engine.load_playbooks()

    event_dict = {
        "event_type": event.event_type,
        "source": event.source,
        "severity": event.severity,
        "payload": event.payload,
    }
    await engine.process_event(event_dict)

    orm.processed = True
    await db.commit()

    return EventResponse.model_validate(orm)


@router.get("", response_model=list[EventResponse])
async def list_events(
    event_type: str | None = None,
    processed: bool | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(EventORM).order_by(EventORM.created_at.desc())
    if event_type:
        query = query.where(EventORM.event_type == event_type)
    if processed is not None:
        query = query.where(EventORM.processed == processed)
    result = await db.execute(query)
    return [EventResponse.model_validate(e) for e in result.scalars().all()]
```

- [ ] **Step 2: Commit**

```bash
git add backend/app/routers/events.py
git commit -m "feat(backend): add events API router for trigger ingestion"
```

---

### Task 8: Approvals API Router

**Files:**
- Create: `backend/app/routers/approvals.py`

- [ ] **Step 1: Implement approvals router**

Create `backend/app/routers/approvals.py`:

```python
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.database import get_db
from app.models.response import (
    ApprovalRequestORM,
    ApprovalResponse,
    ApproveRequest,
    OverrideRequest,
    RejectRequest,
)
from app.services.audit_logger import AuditLogger
from app.services.escalation import EscalationManager

router = APIRouter(prefix="/approvals", tags=["approvals"])


def _get_escalation(db: AsyncSession) -> EscalationManager:
    logger = AuditLogger(db, Path(settings.audit_log_file))
    return EscalationManager(db, logger)


@router.get("", response_model=list[ApprovalResponse])
async def list_approvals(
    status: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(ApprovalRequestORM).order_by(ApprovalRequestORM.created_at.desc())
    if status:
        query = query.where(ApprovalRequestORM.status == status)
    result = await db.execute(query)
    return [ApprovalResponse.model_validate(a) for a in result.scalars().all()]


@router.get("/{approval_id}", response_model=ApprovalResponse)
async def get_approval(approval_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(ApprovalRequestORM).where(ApprovalRequestORM.id == approval_id)
    )
    approval = result.scalar_one_or_none()
    if not approval:
        raise HTTPException(status_code=404, detail="Approval not found")
    return ApprovalResponse.model_validate(approval)


@router.post("/{approval_id}/approve", response_model=ApprovalResponse)
async def approve(
    approval_id: str,
    request: ApproveRequest,
    db: AsyncSession = Depends(get_db),
):
    escalation = _get_escalation(db)
    try:
        result = await escalation.approve(approval_id, request.approver_id)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
    return ApprovalResponse.model_validate(result)


@router.post("/{approval_id}/reject", response_model=ApprovalResponse)
async def reject(
    approval_id: str,
    request: RejectRequest,
    db: AsyncSession = Depends(get_db),
):
    escalation = _get_escalation(db)
    try:
        result = await escalation.reject(approval_id, request.approver_id, request.reason)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
    return ApprovalResponse.model_validate(result)


@router.post("/{approval_id}/override", response_model=ApprovalResponse)
async def override(
    approval_id: str,
    request: OverrideRequest,
    db: AsyncSession = Depends(get_db),
):
    escalation = _get_escalation(db)
    try:
        result = await escalation.override(
            approval_id, request.commander_id, request.decision, request.reason
        )
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
    return ApprovalResponse.model_validate(result)
```

- [ ] **Step 2: Commit**

```bash
git add backend/app/routers/approvals.py
git commit -m "feat(backend): add approvals API with approve/reject/override endpoints"
```

---

### Task 9: Playbooks and Audit API Routers

**Files:**
- Create: `backend/app/routers/playbooks_api.py`
- Create: `backend/app/routers/audit.py`

- [ ] **Step 1: Implement playbooks router**

Create `backend/app/routers/playbooks_api.py`:

```python
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.database import get_db
from app.models.response import AuditLogORM, AuditEntryResponse
from app.services.playbook_engine import PlaybookEngine
from app.services.audit_logger import AuditLogger

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


def _get_engine(db: AsyncSession) -> PlaybookEngine:
    logger = AuditLogger(db, Path(settings.audit_log_file))
    engine = PlaybookEngine(db, logger)
    engine.load_playbooks()
    return engine


@router.get("")
async def list_playbooks(db: AsyncSession = Depends(get_db)):
    engine = _get_engine(db)
    return [
        {
            "id": pb_id,
            "name": pb.get("name", ""),
            "description": pb.get("description", ""),
            "enabled": pb.get("enabled", True),
            "trigger_event_type": pb.get("trigger", {}).get("event_type", ""),
            "action_count": len(pb.get("actions", [])),
        }
        for pb_id, pb in engine.playbooks.items()
    ]


@router.get("/{playbook_id}")
async def get_playbook(playbook_id: str, db: AsyncSession = Depends(get_db)):
    engine = _get_engine(db)
    pb = engine.playbooks.get(playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found")

    # Get recent executions from audit log
    result = await db.execute(
        select(AuditLogORM)
        .where(AuditLogORM.playbook_id == playbook_id)
        .order_by(AuditLogORM.timestamp.desc())
        .limit(20)
    )
    history = [AuditEntryResponse.model_validate(e) for e in result.scalars().all()]

    return {"playbook": pb, "recent_executions": [h.model_dump() for h in history]}


@router.post("/{playbook_id}/enable")
async def enable_playbook(playbook_id: str, db: AsyncSession = Depends(get_db)):
    engine = _get_engine(db)
    if playbook_id not in engine.playbooks:
        raise HTTPException(status_code=404, detail="Playbook not found")
    engine.playbooks[playbook_id]["enabled"] = True
    return {"id": playbook_id, "enabled": True}


@router.post("/{playbook_id}/disable")
async def disable_playbook(playbook_id: str, db: AsyncSession = Depends(get_db)):
    engine = _get_engine(db)
    if playbook_id not in engine.playbooks:
        raise HTTPException(status_code=404, detail="Playbook not found")
    engine.playbooks[playbook_id]["enabled"] = False
    return {"id": playbook_id, "enabled": False}
```

- [ ] **Step 2: Implement audit router**

Create `backend/app/routers/audit.py`:

```python
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.database import get_db
from app.models.response import AuditEntryResponse, AuditLogORM, ChainVerificationResponse
from app.services.audit_logger import AuditLogger

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=list[AuditEntryResponse])
async def query_audit(
    playbook_id: str | None = None,
    action_type: str | None = None,
    from_time: datetime | None = Query(None, alias="from"),
    to_time: datetime | None = Query(None, alias="to"),
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
):
    query = select(AuditLogORM).order_by(AuditLogORM.timestamp.desc()).limit(limit)
    if playbook_id:
        query = query.where(AuditLogORM.playbook_id == playbook_id)
    if action_type:
        query = query.where(AuditLogORM.action_type == action_type)
    if from_time:
        query = query.where(AuditLogORM.timestamp >= from_time)
    if to_time:
        query = query.where(AuditLogORM.timestamp <= to_time)

    result = await db.execute(query)
    return [AuditEntryResponse.model_validate(e) for e in result.scalars().all()]


@router.get("/verify", response_model=ChainVerificationResponse)
async def verify_chain(db: AsyncSession = Depends(get_db)):
    logger = AuditLogger(db, Path(settings.audit_log_file))
    result = await logger.verify()
    return ChainVerificationResponse(**result)
```

- [ ] **Step 3: Commit**

```bash
git add backend/app/routers/playbooks_api.py backend/app/routers/audit.py
git commit -m "feat(backend): add playbooks and audit API routers"
```

---

### Task 10: Sample Playbook YAML Files

**Files:**
- Create: `backend/app/playbooks/high_engagement.yml`
- Create: `backend/app/playbooks/lateral_movement.yml`

- [ ] **Step 1: Create high engagement playbook**

Create `backend/app/playbooks/high_engagement.yml`:

```yaml
id: high_engagement
name: "High Engagement Response"
description: "Triggered when a honeypot sees sustained attacker engagement"
enabled: true

trigger:
  event_type: "engagement_threshold"
  conditions:
    - field: "payload.interactions_24h"
      operator: "gte"
      value: 50
    - field: "payload.unique_attackers_24h"
      operator: "gte"
      value: 3

actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "High engagement detected on {source}"

  - type: "notify_soc"
    escalation: "low"
    params:
      webhook_url: "{config.soc_webhook_url}"
      priority: "high"

  - type: "deploy_honeypot"
    escalation: "medium"
    params:
      service_type: "ssh"
      segment_id: "{source_segment}"

  - type: "isolate_segment"
    escalation: "high"
    params:
      segment_id: "{source_segment}"
```

- [ ] **Step 2: Create lateral movement playbook**

Create `backend/app/playbooks/lateral_movement.yml`:

```yaml
id: lateral_movement
name: "Lateral Movement Detection"
description: "Triggered when attacker activity spans multiple segments"
enabled: true

trigger:
  event_type: "lateral_movement"
  conditions:
    - field: "payload.segments_affected"
      operator: "gte"
      value: 2

actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "Lateral movement detected from {source}"

  - type: "notify_soc"
    escalation: "low"
    params:
      webhook_url: "{config.soc_webhook_url}"
      priority: "critical"
      message: "ALERT: Lateral movement across {payload.segments_affected} segments from {source}"

  - type: "deploy_honeypot"
    escalation: "medium"
    params:
      service_type: "ssh"
      segment_id: "{source_segment}"

  - type: "deploy_honeypot"
    escalation: "medium"
    params:
      service_type: "http"
      segment_id: "{source_segment}"

  - type: "isolate_segment"
    escalation: "critical"
    params:
      segment_id: "{source_segment}"
```

- [ ] **Step 3: Commit**

```bash
git add backend/app/playbooks/
git commit -m "feat(backend): add sample response playbook definitions"
```

---

### Task 11: Wire Routers into Main App with Background Tasks

**Files:**
- Modify: `backend/app/main.py`

- [ ] **Step 1: Update main.py**

Replace `backend/app/main.py`:

```python
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from app.core.config import settings
from app.models.database import async_session_factory, init_db
from app.routers import health, honeypots, segments, suggestions
from app.routers import approvals, audit, events
from app.routers import playbooks_api
from app.services.audit_logger import AuditLogger
from app.services.escalation import EscalationManager
from app.services.playbook_engine import PlaybookEngine


async def _poll_events(engine: PlaybookEngine) -> None:
    """Background task: poll unprocessed events every N seconds."""
    from sqlalchemy import select
    from app.models.response import EventORM
    import json

    while True:
        try:
            async with async_session_factory() as db:
                result = await db.execute(
                    select(EventORM).where(EventORM.processed == False)
                )
                for event_orm in result.scalars().all():
                    event_dict = {
                        "event_type": event_orm.event_type,
                        "source": event_orm.source,
                        "severity": event_orm.severity,
                        "payload": json.loads(event_orm.payload),
                    }
                    logger = AuditLogger(db, Path(settings.audit_log_file))
                    eng = PlaybookEngine(db, logger)
                    eng.load_playbooks()
                    await eng.process_event(event_dict)
                    event_orm.processed = True
                await db.commit()
        except Exception:
            pass  # Log in production
        await asyncio.sleep(settings.engine_poll_interval)


async def _check_approval_timeouts() -> None:
    """Background task: check for expired approvals every N seconds."""
    while True:
        try:
            async with async_session_factory() as db:
                logger = AuditLogger(db, Path(settings.audit_log_file))
                escalation = EscalationManager(db, logger)
                await escalation.check_timeouts()
        except Exception:
            pass  # Log in production
        await asyncio.sleep(settings.approval_check_interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    poll_task = asyncio.create_task(_poll_events(
        PlaybookEngine(None, None)  # Placeholder — real engine created per-poll
    ))
    timeout_task = asyncio.create_task(_check_approval_timeouts())
    yield
    poll_task.cancel()
    timeout_task.cancel()


app = FastAPI(
    title="Cyber Deception Framework",
    description="API for the Cyber Deception Framework",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(health.router, prefix="/api")
app.include_router(segments.router, prefix="/api")
app.include_router(honeypots.router, prefix="/api")
app.include_router(suggestions.router, prefix="/api")
app.include_router(events.router, prefix="/api")
app.include_router(approvals.router, prefix="/api")
app.include_router(playbooks_api.router, prefix="/api")
app.include_router(audit.router, prefix="/api")
```

- [ ] **Step 2: Commit**

```bash
git add backend/app/main.py
git commit -m "feat(backend): wire response engine routers and background tasks into app"
```

---

### Task 12: API Integration Tests

**Files:**
- Create: `backend/tests/test_response_api.py`

- [ ] **Step 1: Create integration tests**

Create `backend/tests/test_response_api.py`:

```python
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def playbook_dir(tmp_path: Path) -> Path:
    d = tmp_path / "playbooks"
    d.mkdir()
    (d / "test_pb.yml").write_text("""
id: test_pb
name: "Test"
description: "Test playbook"
enabled: true
trigger:
  event_type: "engagement_threshold"
  conditions:
    - field: "payload.interactions_24h"
      operator: "gte"
      value: 10
actions:
  - type: "log_only"
    escalation: "low"
    params:
      message: "Triggered on {source}"
""")
    return d


@pytest.fixture
def app(db_session, playbook_dir, tmp_path):
    # Patch settings before importing app
    with patch("app.core.config.settings") as mock_settings:
        mock_settings.playbooks_dir = str(playbook_dir)
        mock_settings.audit_log_file = str(tmp_path / "audit.jsonl")
        mock_settings.database_url = "sqlite+aiosqlite:///:memory:"
        mock_settings.debug = False
        mock_settings.soc_webhook_url = ""
        mock_settings.escalation_high_timeout = 300
        mock_settings.escalation_high_timeout_action = "escalate"
        mock_settings.escalation_critical_timeout = 600
        mock_settings.escalation_critical_timeout_action = "reject"
        mock_settings.engine_poll_interval = 30
        mock_settings.approval_check_interval = 10
        mock_settings.ml_service_url = "http://localhost:8001"
        mock_settings.honeypot_port_min = 10000
        mock_settings.honeypot_port_max = 11000

        from app.main import app as real_app

        async def override_get_db():
            yield db_session

        real_app.dependency_overrides[get_db] = override_get_db
        yield real_app
        real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_ingest_event(client):
    response = await client.post("/api/events", json={
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    })
    assert response.status_code == 201
    data = response.json()
    assert data["event_type"] == "engagement_threshold"
    assert data["processed"] is True


@pytest.mark.asyncio
async def test_list_events(client):
    await client.post("/api/events", json={
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "low",
        "payload": {"interactions_24h": 5},
    })
    response = await client.get("/api/events")
    assert response.status_code == 200
    assert len(response.json()) == 1


@pytest.mark.asyncio
async def test_list_playbooks(client):
    response = await client.get("/api/playbooks")
    assert response.status_code == 200
    data = response.json()
    assert len(data) >= 1
    assert any(pb["id"] == "test_pb" for pb in data)


@pytest.mark.asyncio
async def test_get_playbook(client):
    response = await client.get("/api/playbooks/test_pb")
    assert response.status_code == 200
    data = response.json()
    assert data["playbook"]["id"] == "test_pb"
    assert "recent_executions" in data


@pytest.mark.asyncio
async def test_disable_enable_playbook(client):
    response = await client.post("/api/playbooks/test_pb/disable")
    assert response.status_code == 200
    assert response.json()["enabled"] is False

    response = await client.post("/api/playbooks/test_pb/enable")
    assert response.status_code == 200
    assert response.json()["enabled"] is True


@pytest.mark.asyncio
async def test_audit_query(client):
    # Trigger an event to generate audit entries
    await client.post("/api/events", json={
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    })

    response = await client.get("/api/audit")
    assert response.status_code == 200
    entries = response.json()
    assert len(entries) >= 1


@pytest.mark.asyncio
async def test_audit_verify(client):
    await client.post("/api/events", json={
        "event_type": "engagement_threshold",
        "source": "hp-001",
        "severity": "high",
        "payload": {"interactions_24h": 60, "unique_attackers_24h": 5},
    })

    response = await client.get("/api/audit/verify")
    assert response.status_code == 200
    data = response.json()
    assert data["chain_intact"] is True


@pytest.mark.asyncio
async def test_approval_list_empty(client):
    response = await client.get("/api/approvals")
    assert response.status_code == 200
    assert response.json() == []
```

- [ ] **Step 2: Run full backend test suite**

Run: `cd backend && poetry run pytest tests/ -v`
Expected: All tests PASS

- [ ] **Step 3: Commit**

```bash
git add backend/tests/test_response_api.py
git commit -m "feat(backend): add response engine API integration tests"
```

---

### Task 13: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add response engine documentation to CLAUDE.md**

Add after the honeypot management bullet points in the backend section:

```markdown
- **Response Engine**:
  - `app/services/playbook_engine.py` — YAML playbook loading + trigger evaluation
  - `app/services/escalation.py` — 4-level escalation matrix (low/medium/high/critical)
  - `app/services/audit_logger.py` — cryptographically chained dual-persistence audit log
  - `app/services/actions/` — pluggable action types (log_only, deploy_honeypot, isolate_segment, notify_soc)
  - `app/playbooks/` — YAML playbook definitions
  - `app/routers/events.py` — event ingestion
  - `app/routers/approvals.py` — human-in-the-loop approval workflow
  - `app/routers/playbooks_api.py` — playbook management
  - `app/routers/audit.py` — audit trail query + chain verification
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with response playbook engine documentation"
```
