# Simulation Mode Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add dry-run and batch replay simulation that processes events through the full pipeline without production side effects, storing results in isolated tables.

**Architecture:** SimulationEngine wraps existing pipeline components (enrichment, correlation, alert computation, playbook action evaluation) and intercepts side effects at the action execution boundary. Results stored in SimulationRunORM + SimulationResultORM tables, completely isolated from production data. API at `/api/simulations`.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, existing pipeline services

---

## File Structure

```
backend/app/
  models/
    simulation.py              # SimulationRunORM, SimulationResultORM, schemas
  services/
    simulation_engine.py       # SimulationEngine orchestrator
  routers/
    simulations.py             # Simulation API endpoints
backend/tests/
  test_simulation_models.py
  test_simulation_engine.py
  test_simulations_api.py
```

---

### Task 1: Simulation Data Models

**Files:**
- Create: `backend/app/models/simulation.py`
- Test: `backend/tests/test_simulation_models.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_simulation_models.py`:

```python
import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.simulation import (
    SimulationRunORM, SimulationResultORM,
    SimulationRunResponse, SimulationResultResponse,
    SimulationCreateSingleEvent, SimulationCreateBatchReplay,
    VALID_SIM_MODES, VALID_SIM_STATUSES, VALID_RESULT_TYPES,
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
async def test_simulation_run_crud(db):
    run = SimulationRunORM(
        id=str(uuid.uuid4()), name="Test Run", mode="single_event",
        status="pending", config=json.dumps({"enabled_playbooks": ["all"]}),
        total_events=0, created_by="user-1",
        created_at=datetime.now(timezone.utc),
        summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()
    result = await db.execute(select(SimulationRunORM).where(SimulationRunORM.name == "Test Run"))
    fetched = result.scalar_one()
    assert fetched.mode == "single_event"
    assert fetched.status == "pending"


@pytest.mark.asyncio
async def test_simulation_result_crud(db):
    run = SimulationRunORM(
        id="run-1", name="R", mode="single_event", status="completed",
        config=json.dumps({}), total_events=1, created_by="u1",
        created_at=datetime.now(timezone.utc), summary=json.dumps({}),
    )
    db.add(run)
    await db.flush()
    res = SimulationResultORM(
        id=str(uuid.uuid4()), run_id="run-1", result_type="action",
        data=json.dumps({"action_type": "isolate_segment", "status": "simulated"}),
        event_id="evt-1", created_at=datetime.now(timezone.utc),
    )
    db.add(res)
    await db.commit()
    result = await db.execute(select(SimulationResultORM).where(SimulationResultORM.run_id == "run-1"))
    fetched = result.scalar_one()
    assert fetched.result_type == "action"
    assert json.loads(fetched.data)["status"] == "simulated"


def test_valid_constants():
    assert VALID_SIM_MODES == {"single_event", "batch_replay"}
    assert VALID_SIM_STATUSES == {"pending", "running", "completed", "failed"}
    assert VALID_RESULT_TYPES == {"action", "alert", "incident", "enrichment"}


def test_run_response_parses_json():
    resp = SimulationRunResponse.model_validate({
        "id": "r1", "name": "Test", "mode": "single_event", "status": "completed",
        "config": '{"enabled_playbooks": ["all"]}',
        "total_events": 1, "created_by": "u1",
        "created_at": datetime.now(timezone.utc), "completed_at": None,
        "summary": '{"actions": 2, "alerts": 1}',
    })
    assert resp.config["enabled_playbooks"] == ["all"]
    assert resp.summary["actions"] == 2


def test_result_response_parses_json():
    resp = SimulationResultResponse.model_validate({
        "id": "r1", "run_id": "run-1", "result_type": "action",
        "data": '{"action_type": "deploy_honeypot", "status": "simulated"}',
        "event_id": "e1", "created_at": datetime.now(timezone.utc),
    })
    assert resp.data["action_type"] == "deploy_honeypot"


def test_single_event_create_schema():
    req = SimulationCreateSingleEvent(
        name="Test", mode="single_event",
        event={"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {}},
        config={"enabled_playbooks": ["all"]},
    )
    assert req.mode == "single_event"
    assert req.event["event_type"] == "ssh_brute_force"


def test_batch_replay_create_schema():
    req = SimulationCreateBatchReplay(
        name="Replay", mode="batch_replay",
        config={"from_time": "2026-04-10T00:00:00Z", "to_time": "2026-04-11T00:00:00Z"},
    )
    assert req.mode == "batch_replay"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_simulation_models.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create simulation models**

Create `backend/app/models/simulation.py`:

```python
import json
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Column, DateTime, Integer, String

from app.models.database import Base

VALID_SIM_MODES = {"single_event", "batch_replay"}
VALID_SIM_STATUSES = {"pending", "running", "completed", "failed"}
VALID_RESULT_TYPES = {"action", "alert", "incident", "enrichment"}


class SimulationRunORM(Base):
    __tablename__ = "simulation_runs"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    mode = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    config = Column(String, nullable=False, default="{}")
    total_events = Column(Integer, nullable=False, default=0)
    created_by = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)
    summary = Column(String, nullable=False, default="{}")


class SimulationResultORM(Base):
    __tablename__ = "simulation_results"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    run_id = Column(String, nullable=False)
    result_type = Column(String, nullable=False)
    data = Column(String, nullable=False, default="{}")
    event_id = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


def _parse_json(v):
    if isinstance(v, str):
        return json.loads(v)
    return v


class SimulationRunResponse(PydanticBase):
    id: str
    name: str
    mode: str
    status: str
    config: dict
    total_events: int
    created_by: str
    created_at: datetime
    completed_at: datetime | None
    summary: dict
    model_config = {"from_attributes": True}

    @field_validator("config", mode="before")
    @classmethod
    def parse_config(cls, v):
        return _parse_json(v)

    @field_validator("summary", mode="before")
    @classmethod
    def parse_summary(cls, v):
        return _parse_json(v)


class SimulationResultResponse(PydanticBase):
    id: str
    run_id: str
    result_type: str
    data: dict
    event_id: str | None
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_validator("data", mode="before")
    @classmethod
    def parse_data(cls, v):
        return _parse_json(v)


class SimulationCreateSingleEvent(PydanticBase):
    name: str
    mode: str = "single_event"
    event: dict
    config: dict = {}

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v):
        if v != "single_event":
            raise ValueError("mode must be 'single_event'")
        return v


class SimulationCreateBatchReplay(PydanticBase):
    name: str
    mode: str = "batch_replay"
    config: dict = {}

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v):
        if v != "batch_replay":
            raise ValueError("mode must be 'batch_replay'")
        return v
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_simulation_models.py -v`
Expected: All 7 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/models/simulation.py tests/test_simulation_models.py
git commit -m "feat: add simulation data models (SimulationRunORM, SimulationResultORM)"
```

---

### Task 2: Simulation Engine

**Files:**
- Create: `backend/app/services/simulation_engine.py`
- Test: `backend/tests/test_simulation_engine.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_simulation_engine.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.response import EventORM
from app.models.simulation import SimulationRunORM, SimulationResultORM
from app.models.enrichment import AlertORM, AttackerProfileORM, IncidentORM
from app.services.simulation_engine import SimulationEngine


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot  # noqa: F401
    import app.models.response  # noqa: F401
    import app.models.containment  # noqa: F401
    import app.models.enrichment  # noqa: F401
    import app.models.auth  # noqa: F401
    import app.models.simulation  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_single_event_produces_results(db):
    engine = SimulationEngine(db)
    run_id = str(uuid.uuid4())
    run = SimulationRunORM(
        id=run_id, name="Test", mode="single_event", status="pending",
        config=json.dumps({}), total_events=0, created_by="u1",
        created_at=datetime.now(timezone.utc), summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    event = {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {"honeypot_id": "hp-1"}}
    results = await engine.run_single_event(event, {}, run_id)
    assert len(results) > 0
    # Should have at least an enrichment result
    types = [r.result_type for r in results]
    assert "enrichment" in types


@pytest.mark.asyncio
async def test_single_event_produces_alert_result(db):
    engine = SimulationEngine(db)
    run_id = str(uuid.uuid4())
    run = SimulationRunORM(
        id=run_id, name="Test", mode="single_event", status="pending",
        config=json.dumps({}), total_events=0, created_by="u1",
        created_at=datetime.now(timezone.utc), summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    event = {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {"honeypot_id": "hp-1"}}
    results = await engine.run_single_event(event, {}, run_id)
    types = [r.result_type for r in results]
    assert "alert" in types
    alert_result = [r for r in results if r.result_type == "alert"][0]
    data = json.loads(alert_result.data)
    assert "severity" in data
    assert "title" in data


@pytest.mark.asyncio
async def test_single_event_does_not_create_real_alert(db):
    engine = SimulationEngine(db)
    run_id = str(uuid.uuid4())
    run = SimulationRunORM(
        id=run_id, name="Test", mode="single_event", status="pending",
        config=json.dumps({}), total_events=0, created_by="u1",
        created_at=datetime.now(timezone.utc), summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    event = {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {}}
    await engine.run_single_event(event, {}, run_id)

    # No real alerts should exist
    result = await db.execute(select(AlertORM))
    assert list(result.scalars().all()) == []


@pytest.mark.asyncio
async def test_single_event_does_not_create_real_attacker_profile(db):
    engine = SimulationEngine(db)
    run_id = str(uuid.uuid4())
    run = SimulationRunORM(
        id=run_id, name="Test", mode="single_event", status="pending",
        config=json.dumps({}), total_events=0, created_by="u1",
        created_at=datetime.now(timezone.utc), summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    event = {"event_type": "ssh_brute_force", "source": "10.99.99.99", "severity": "high", "payload": {}}
    await engine.run_single_event(event, {}, run_id)

    # No real attacker profile should exist for this IP
    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "10.99.99.99"))
    assert result.scalar_one_or_none() is None


@pytest.mark.asyncio
async def test_single_event_action_simulation(db):
    engine = SimulationEngine(db)
    run_id = str(uuid.uuid4())
    run = SimulationRunORM(
        id=run_id, name="Test", mode="single_event", status="pending",
        config=json.dumps({}), total_events=0, created_by="u1",
        created_at=datetime.now(timezone.utc), summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    # Use an event that matches existing playbooks (if any)
    event = {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high",
             "payload": {"interactions_24h": 100, "unique_attackers_24h": 10, "honeypot_id": "hp-1"}}
    results = await engine.run_single_event(event, {}, run_id)
    action_results = [r for r in results if r.result_type == "action"]
    for ar in action_results:
        data = json.loads(ar.data)
        assert data["status"] == "simulated"


@pytest.mark.asyncio
async def test_batch_replay(db):
    # Seed some historical events
    for i in range(3):
        db.add(EventORM(
            id=str(uuid.uuid4()), event_type="ssh_brute_force",
            source=f"10.0.0.{i+1}", severity="high",
            payload=json.dumps({"honeypot_id": f"hp-{i}"}),
            processed=True,
            created_at=datetime.now(timezone.utc) - timedelta(hours=1),
        ))
    await db.commit()

    engine = SimulationEngine(db)
    run_id = str(uuid.uuid4())
    run = SimulationRunORM(
        id=run_id, name="Replay", mode="batch_replay", status="pending",
        config=json.dumps({
            "from_time": (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(),
            "to_time": datetime.now(timezone.utc).isoformat(),
        }),
        total_events=0, created_by="u1",
        created_at=datetime.now(timezone.utc), summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    results = await engine.run_batch_replay(run.config, run_id)
    assert len(results) > 0

    # Should have processed 3 events
    run_result = await db.execute(select(SimulationRunORM).where(SimulationRunORM.id == run_id))
    updated_run = run_result.scalar_one()
    assert updated_run.total_events == 3


@pytest.mark.asyncio
async def test_batch_replay_no_real_side_effects(db):
    db.add(EventORM(
        id=str(uuid.uuid4()), event_type="port_scan",
        source="10.0.0.50", severity="low",
        payload=json.dumps({}), processed=True,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=30),
    ))
    await db.commit()

    engine = SimulationEngine(db)
    run_id = str(uuid.uuid4())
    run = SimulationRunORM(
        id=run_id, name="Replay", mode="batch_replay", status="pending",
        config=json.dumps({
            "from_time": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
            "to_time": datetime.now(timezone.utc).isoformat(),
        }),
        total_events=0, created_by="u1",
        created_at=datetime.now(timezone.utc), summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    await engine.run_batch_replay(run.config, run_id)

    # No real alerts or incidents
    alerts = await db.execute(select(AlertORM))
    assert list(alerts.scalars().all()) == []
    incidents = await db.execute(select(IncidentORM))
    assert list(incidents.scalars().all()) == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_simulation_engine.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create simulation engine**

Create `backend/app/services/simulation_engine.py`:

```python
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.response import EventORM
from app.models.simulation import SimulationResultORM, SimulationRunORM
from app.services.enrichment.providers import (
    EnrichmentFragment,
    GeoIPProvider,
    HistoricalProvider,
    ThreatIntelProvider,
    TTPClassifier,
)
from app.services.correlation.engine import CorrelationEngine
from app.services.correlation.rules import SEVERITY_RANK
from app.services.playbook_engine import PlaybookEngine
from app.services.audit_logger import AuditLogger
import app.services.actions  # noqa: F401 — registers all actions
from app.services.action_registry import ACTION_REGISTRY


class SimulationEngine:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def _simulate_enrichment(self, event: dict) -> dict:
        """Run enrichment providers without persisting profile/session changes."""
        import asyncio

        providers = [GeoIPProvider(), HistoricalProvider(self.db), ThreatIntelProvider(), TTPClassifier()]
        tasks = [p.enrich(event, None) for p in providers]
        fragments = await asyncio.gather(*tasks)

        fragment_map = {f.provider_name: f.data for f in fragments}

        # Compute threat score heuristic
        score = 0.0
        ti = fragment_map.get("threat_intel", {})
        if ti.get("is_known_malicious"):
            score += 0.4
        hist = fragment_map.get("historical", {})
        if hist.get("total_prior_events", 0) > 10:
            score += 0.1
        ttp = fragment_map.get("ttp_classifier", {})
        techniques = ttp.get("techniques", [])
        if len(techniques) >= 1:
            score += 0.1
        score = min(score, 1.0)

        return {
            "attacker_ip": event.get("source", ""),
            "threat_score": score,
            "techniques": techniques,
            "fragments": fragment_map,
        }

    async def _simulate_correlation(self, enriched: dict, event: dict) -> dict:
        """Run correlation rules without creating real alerts."""
        # Build a minimal EnrichmentResult-like for correlation
        from app.services.enrichment.pipeline import EnrichmentResult
        from app.services.enrichment.providers import EnrichmentFragment

        fragments = {
            k: EnrichmentFragment(provider_name=k, data=v)
            for k, v in enriched.get("fragments", {}).items()
        }

        er = EnrichmentResult(
            attacker_ip=enriched.get("attacker_ip", ""),
            attacker_profile_id="sim-" + str(uuid.uuid4())[:8],
            event=event,
            fragments=fragments,
            threat_score=enriched.get("threat_score", 0.0),
            techniques=enriched.get("techniques", []),
        )

        engine = CorrelationEngine(self.db)
        match = await engine.evaluate(er)
        return {
            "rule_name": match.rule_name,
            "severity_override": match.severity_override,
            "incident_grouping_key": match.incident_grouping_key,
            "matched_event_ids": match.matched_event_ids,
        }

    def _simulate_alert(self, enriched: dict, correlation: dict, event: dict) -> dict:
        """Compute what alert would be created without persisting."""
        severity = correlation.get("severity_override") or event.get("severity", "medium")
        attacker_ip = enriched.get("attacker_ip", "unknown")
        event_type = event.get("event_type", "unknown")
        dedup_content = f"{attacker_ip}:{correlation.get('rule_name', 'default')}:0"
        dedup_hash = hashlib.sha256(dedup_content.encode()).hexdigest()

        return {
            "title": f"{event_type} from {attacker_ip}",
            "severity": severity,
            "status": "simulated",
            "correlation_rule": correlation.get("rule_name", "default"),
            "dedup_hash": dedup_hash,
            "attacker_ip": attacker_ip,
            "enrichment_summary": {
                "threat_score": enriched.get("threat_score", 0.0),
                "techniques_count": len(enriched.get("techniques", [])),
            },
        }

    def _simulate_incident(self, alert_data: dict, correlation: dict) -> dict:
        """Compute what incident would be created/updated."""
        return {
            "title": f"Incident for {alert_data.get('attacker_ip', 'unknown')}",
            "severity": alert_data.get("severity", "medium"),
            "status": "simulated",
            "grouping_key": correlation.get("incident_grouping_key", "unknown"),
        }

    async def _simulate_actions(self, event: dict) -> list[dict]:
        """Evaluate playbook triggers and simulate actions without executing."""
        logger = AuditLogger(self.db, Path(settings.audit_log_file))
        engine = PlaybookEngine(self.db, logger)
        engine.load_playbooks()

        simulated_actions = []
        for pb_id, playbook in engine.playbooks.items():
            if not playbook.get("enabled", True):
                continue
            if engine._matches_trigger(playbook, event):
                for action_def in playbook.get("actions", []):
                    action_type = action_def["type"]
                    escalation = action_def.get("escalation", "low")
                    params = engine._resolve_params(action_def.get("params", {}), event)
                    action_cls = ACTION_REGISTRY.get(action_type)

                    is_valid = False
                    if action_cls:
                        action = action_cls()
                        is_valid = await action.validate(params, {"event": event})

                    from app.services.escalation import ESCALATION_CONFIG
                    esc_config = ESCALATION_CONFIG.get(escalation, {})

                    simulated_actions.append({
                        "status": "simulated",
                        "playbook_id": pb_id,
                        "action_type": action_type,
                        "params": params,
                        "escalation": escalation,
                        "is_valid": is_valid,
                        "would_require_approval": esc_config.get("requires_approval", False),
                        "required_approvals": esc_config.get("required_approvals", 0),
                    })
        return simulated_actions

    async def run_single_event(self, event: dict, config: dict, run_id: str) -> list[SimulationResultORM]:
        """Process one event through the full simulated pipeline."""
        results = []
        now = datetime.now(timezone.utc)

        # 1. Enrichment (read-only, no profile persistence)
        enriched = await self._simulate_enrichment(event)
        enrichment_result = SimulationResultORM(
            id=str(uuid.uuid4()), run_id=run_id, result_type="enrichment",
            data=json.dumps(enriched), event_id=event.get("id"),
            created_at=now,
        )
        self.db.add(enrichment_result)
        results.append(enrichment_result)

        # 2. Correlation
        correlation = await self._simulate_correlation(enriched, event)

        # 3. Alert computation
        alert_data = self._simulate_alert(enriched, correlation, event)
        alert_result = SimulationResultORM(
            id=str(uuid.uuid4()), run_id=run_id, result_type="alert",
            data=json.dumps(alert_data), event_id=event.get("id"),
            created_at=now,
        )
        self.db.add(alert_result)
        results.append(alert_result)

        # 4. Incident computation
        incident_data = self._simulate_incident(alert_data, correlation)
        incident_result = SimulationResultORM(
            id=str(uuid.uuid4()), run_id=run_id, result_type="incident",
            data=json.dumps(incident_data), event_id=event.get("id"),
            created_at=now,
        )
        self.db.add(incident_result)
        results.append(incident_result)

        # 5. Action simulation
        actions = await self._simulate_actions(event)
        for action_data in actions:
            action_result = SimulationResultORM(
                id=str(uuid.uuid4()), run_id=run_id, result_type="action",
                data=json.dumps(action_data), event_id=event.get("id"),
                created_at=now,
            )
            self.db.add(action_result)
            results.append(action_result)

        await self.db.commit()
        return results

    async def run_batch_replay(self, config_json: str, run_id: str) -> list[SimulationResultORM]:
        """Replay historical events through the simulated pipeline."""
        config = json.loads(config_json) if isinstance(config_json, str) else config_json
        from_time = datetime.fromisoformat(config["from_time"])
        to_time = datetime.fromisoformat(config["to_time"])

        result = await self.db.execute(
            select(EventORM).where(
                EventORM.created_at >= from_time,
                EventORM.created_at <= to_time,
            ).order_by(EventORM.created_at.asc())
        )
        events = list(result.scalars().all())

        all_results = []
        for event_orm in events:
            event_dict = {
                "id": event_orm.id,
                "event_type": event_orm.event_type,
                "source": event_orm.source,
                "severity": event_orm.severity,
                "payload": json.loads(event_orm.payload),
            }
            results = await self.run_single_event(event_dict, config, run_id)
            all_results.extend(results)

        # Update run
        run_result = await self.db.execute(
            select(SimulationRunORM).where(SimulationRunORM.id == run_id)
        )
        run = run_result.scalar_one()
        run.total_events = len(events)
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)

        # Compute summary
        type_counts = {}
        actions_requiring_approval = 0
        for r in all_results:
            type_counts[r.result_type] = type_counts.get(r.result_type, 0) + 1
            if r.result_type == "action":
                data = json.loads(r.data)
                if data.get("would_require_approval"):
                    actions_requiring_approval += 1

        run.summary = json.dumps({
            "total_results": len(all_results),
            "actions": type_counts.get("action", 0),
            "alerts": type_counts.get("alert", 0),
            "incidents": type_counts.get("incident", 0),
            "enrichments": type_counts.get("enrichment", 0),
            "actions_requiring_approval": actions_requiring_approval,
        })
        await self.db.commit()
        return all_results
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_simulation_engine.py -v`
Expected: All 7 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/simulation_engine.py tests/test_simulation_engine.py
git commit -m "feat: add simulation engine with single-event and batch replay modes"
```

---

### Task 3: Simulations API Router

**Files:**
- Create: `backend/app/routers/simulations.py`
- Modify: `backend/app/main.py` (mount router)
- Test: `backend/tests/test_simulations_api.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_simulations_api.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.response import EventORM
from app.models.simulation import SimulationRunORM, SimulationResultORM


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot  # noqa: F401
    import app.models.response  # noqa: F401
    import app.models.containment  # noqa: F401
    import app.models.enrichment  # noqa: F401
    import app.models.auth  # noqa: F401
    import app.models.simulation  # noqa: F401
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

    from app.core.security import get_current_user, CurrentUser
    async def override_auth():
        return CurrentUser(id="test-admin", username="admin", role="commander")
    real_app.dependency_overrides[get_current_user] = override_auth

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


@pytest.mark.asyncio
async def test_create_single_event_simulation(client):
    resp = await client.post("/api/simulations", json={
        "name": "Test SSH attack",
        "mode": "single_event",
        "event": {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {}},
        "config": {},
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "Test SSH attack"
    assert data["mode"] == "single_event"
    assert data["status"] == "completed"
    assert data["total_events"] == 1
    assert data["summary"]["alerts"] >= 1


@pytest.mark.asyncio
async def test_create_batch_replay_simulation(client, db):
    # Seed events
    for i in range(2):
        db.add(EventORM(
            id=str(uuid.uuid4()), event_type="port_scan",
            source=f"10.0.0.{i+1}", severity="low",
            payload=json.dumps({}), processed=True,
            created_at=datetime.now(timezone.utc) - timedelta(minutes=30),
        ))
    await db.commit()

    resp = await client.post("/api/simulations", json={
        "name": "Replay test",
        "mode": "batch_replay",
        "config": {
            "from_time": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
            "to_time": datetime.now(timezone.utc).isoformat(),
        },
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["mode"] == "batch_replay"
    assert data["total_events"] == 2
    assert data["status"] == "completed"


@pytest.mark.asyncio
async def test_list_simulations(client):
    # Create two runs
    await client.post("/api/simulations", json={
        "name": "Run A", "mode": "single_event",
        "event": {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {}},
    })
    await client.post("/api/simulations", json={
        "name": "Run B", "mode": "single_event",
        "event": {"event_type": "port_scan", "source": "10.0.0.2", "severity": "low", "payload": {}},
    })
    resp = await client.get("/api/simulations")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_get_simulation(client):
    create_resp = await client.post("/api/simulations", json={
        "name": "Detail Test", "mode": "single_event",
        "event": {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {}},
    })
    run_id = create_resp.json()["id"]
    resp = await client.get(f"/api/simulations/{run_id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == run_id


@pytest.mark.asyncio
async def test_get_simulation_results(client):
    create_resp = await client.post("/api/simulations", json={
        "name": "Results Test", "mode": "single_event",
        "event": {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {}},
    })
    run_id = create_resp.json()["id"]
    resp = await client.get(f"/api/simulations/{run_id}/results")
    assert resp.status_code == 200
    results = resp.json()
    assert len(results) >= 1
    types = [r["result_type"] for r in results]
    assert "enrichment" in types
    assert "alert" in types


@pytest.mark.asyncio
async def test_get_simulation_results_filter_type(client):
    create_resp = await client.post("/api/simulations", json={
        "name": "Filter Test", "mode": "single_event",
        "event": {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {}},
    })
    run_id = create_resp.json()["id"]
    resp = await client.get(f"/api/simulations/{run_id}/results?result_type=alert")
    assert resp.status_code == 200
    for r in resp.json():
        assert r["result_type"] == "alert"


@pytest.mark.asyncio
async def test_delete_simulation(client):
    create_resp = await client.post("/api/simulations", json={
        "name": "Delete Me", "mode": "single_event",
        "event": {"event_type": "ssh_brute_force", "source": "10.0.0.1", "severity": "high", "payload": {}},
    })
    run_id = create_resp.json()["id"]
    resp = await client.delete(f"/api/simulations/{run_id}")
    assert resp.status_code == 204
    # Verify gone
    resp2 = await client.get(f"/api/simulations/{run_id}")
    assert resp2.status_code == 404


@pytest.mark.asyncio
async def test_get_simulation_not_found(client):
    resp = await client.get("/api/simulations/nonexistent")
    assert resp.status_code == 404
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_simulations_api.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create simulations router**

Create `backend/app/routers/simulations.py`:

```python
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.simulation import (
    SimulationCreateBatchReplay,
    SimulationCreateSingleEvent,
    SimulationResultORM,
    SimulationResultResponse,
    SimulationRunORM,
    SimulationRunResponse,
)
from app.services.simulation_engine import SimulationEngine

router = APIRouter(prefix="/simulations", tags=["simulations"])


@router.post("", response_model=SimulationRunResponse, status_code=201)
async def create_simulation(
    db: AsyncSession = Depends(get_db),
    current_user: CurrentUser = Depends(require_role("responder")),
    body: dict = None,
):
    # Parse mode to determine schema
    if body is None:
        raise HTTPException(status_code=422, detail="Request body required")
    mode = body.get("mode", "single_event")

    run_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    run = SimulationRunORM(
        id=run_id, name=body.get("name", "Unnamed"),
        mode=mode, status="running",
        config=json.dumps(body.get("config", {})),
        total_events=0, created_by=current_user.id,
        created_at=now, summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    engine = SimulationEngine(db)

    try:
        if mode == "single_event":
            event = body.get("event")
            if not event:
                raise HTTPException(status_code=422, detail="event required for single_event mode")
            results = await engine.run_single_event(event, body.get("config", {}), run_id)
            run.total_events = 1
            run.status = "completed"
            run.completed_at = datetime.now(timezone.utc)
            # Compute summary
            type_counts = {}
            approval_count = 0
            for r in results:
                type_counts[r.result_type] = type_counts.get(r.result_type, 0) + 1
                if r.result_type == "action":
                    data = json.loads(r.data)
                    if data.get("would_require_approval"):
                        approval_count += 1
            run.summary = json.dumps({
                "total_results": len(results),
                "actions": type_counts.get("action", 0),
                "alerts": type_counts.get("alert", 0),
                "incidents": type_counts.get("incident", 0),
                "enrichments": type_counts.get("enrichment", 0),
                "actions_requiring_approval": approval_count,
            })
        elif mode == "batch_replay":
            await engine.run_batch_replay(run.config, run_id)
            # run_batch_replay updates the run internally
        else:
            raise HTTPException(status_code=422, detail=f"Invalid mode: {mode}")

        await db.commit()
    except Exception as e:
        run.status = "failed"
        run.summary = json.dumps({"error": str(e)})
        await db.commit()
        if isinstance(e, HTTPException):
            raise
        raise HTTPException(status_code=500, detail=str(e))

    # Refresh from DB
    result = await db.execute(select(SimulationRunORM).where(SimulationRunORM.id == run_id))
    return SimulationRunResponse.model_validate(result.scalar_one())


@router.get("", response_model=list[SimulationRunResponse])
async def list_simulations(
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(select(SimulationRunORM).order_by(SimulationRunORM.created_at.desc()))
    return [SimulationRunResponse.model_validate(r) for r in result.scalars().all()]


@router.get("/{run_id}", response_model=SimulationRunResponse)
async def get_simulation(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(select(SimulationRunORM).where(SimulationRunORM.id == run_id))
    run = result.scalar_one_or_none()
    if not run:
        raise HTTPException(status_code=404, detail="Simulation run not found")
    return SimulationRunResponse.model_validate(run)


@router.get("/{run_id}/results", response_model=list[SimulationResultResponse])
async def get_simulation_results(
    run_id: str,
    result_type: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("viewer")),
):
    query = select(SimulationResultORM).where(SimulationResultORM.run_id == run_id)
    if result_type:
        query = query.where(SimulationResultORM.result_type == result_type)
    query = query.order_by(SimulationResultORM.created_at.asc())
    result = await db.execute(query)
    return [SimulationResultResponse.model_validate(r) for r in result.scalars().all()]


@router.delete("/{run_id}", status_code=204)
async def delete_simulation(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(select(SimulationRunORM).where(SimulationRunORM.id == run_id))
    run = result.scalar_one_or_none()
    if not run:
        raise HTTPException(status_code=404, detail="Simulation run not found")
    # Delete results first
    results = await db.execute(select(SimulationResultORM).where(SimulationResultORM.run_id == run_id))
    for r in results.scalars().all():
        await db.delete(r)
    await db.delete(run)
    await db.commit()
    return Response(status_code=204)
```

- [ ] **Step 4: Mount router in main.py**

Add import:
```python
from app.routers import simulations
```

Add mount:
```python
app.include_router(simulations.router, prefix="/api")
```

- [ ] **Step 5: Run tests**

Run: `cd backend && poetry run pytest tests/test_simulations_api.py -v`
Expected: All 8 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/simulations.py app/main.py tests/test_simulations_api.py
git commit -m "feat: add simulations API with single-event and batch replay endpoints"
```

---

### Task 4: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add simulation mode documentation**

Add after the Authentication & RBAC section in CLAUDE.md:

```markdown
- **Simulation Mode**:
  - `app/services/simulation_engine.py` — simulation orchestrator (single-event dry-run + batch replay)
  - `app/models/simulation.py` — SimulationRun, SimulationResult models
  - `app/routers/simulations.py` — simulation API (create, list, get results, delete)
  - Processes events through enrichment, correlation, alert computation, and action evaluation without side effects
  - Results stored in isolated simulation tables, never mixed with production data
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with simulation mode documentation"
```
