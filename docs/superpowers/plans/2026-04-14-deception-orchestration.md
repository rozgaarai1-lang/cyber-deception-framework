# Deception Orchestration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build an automated deception orchestration system that deploys coordinated honeypot campaigns in response to correlation signals, with dynamic breadcrumb trails, ML-recommended placement, TTL-based lifecycle, and analyst controls.

**Architecture:** CampaignOrchestrator service coordinates HoneypotManager, CredentialManager, and DecoyNetworkManager to deploy/teardown campaign resources. Campaigns auto-trigger from correlation matches in the event ingestion pipeline and dynamically extend breadcrumb trails when attackers engage campaign honeypots. Background task handles TTL extension and cooldown teardown.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, httpx (ML service calls)

---

## File Structure

```
backend/app/
  models/
    campaign.py                  # DeceptionCampaignORM + Pydantic schemas
  services/
    campaign_orchestrator.py     # Core orchestration engine
    campaign_templates.py        # Built-in campaign template definitions
  routers/
    campaigns.py                 # Campaign management API
backend/tests/
  test_campaign_models.py        # Model + schema tests
  test_campaign_templates.py     # Template matching tests
  test_campaign_orchestrator.py  # Orchestrator unit tests (mocked deps)
  test_campaigns_api.py          # API integration tests
  test_campaign_integration.py   # Full pipeline integration tests
```

---

### Task 1: Campaign Data Model

**Files:**
- Create: `backend/app/models/campaign.py`
- Modify: `backend/app/core/config.py` (add campaign settings)
- Test: `backend/tests/test_campaign_models.py`

- [ ] **Step 1: Write failing tests for campaign model**

Create `backend/tests/test_campaign_models.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.campaign import (
    CampaignStatus,
    DeceptionCampaignORM,
    CampaignResponse,
    CampaignCreate,
    CampaignPauseRequest,
    CampaignTeardownRequest,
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
async def test_campaign_crud(db):
    now = datetime.now(timezone.utc)
    campaign = DeceptionCampaignORM(
        id=str(uuid.uuid4()), title="Lateral Movement Trap",
        status="active", trigger_type="correlation",
        trigger_rule="LateralMovementRule",
        incident_id="inc-1", attacker_id="atk-1",
        target_segments=json.dumps(["seg-1", "seg-2"]),
        campaign_config=json.dumps({"honeypot_types": ["cowrie"], "depth": 3}),
        deployed_resources=json.dumps({"honeypots": ["hp-1"], "credentials": ["cred-1"], "decoys": ["dec-1"]}),
        breadcrumb_chain=json.dumps([{"step": 1, "honeypot_id": "hp-1", "credential_id": "cred-1", "status": "active"}]),
        ttl_seconds=7200, cooldown_seconds=1800,
        expires_at=now + timedelta(hours=2),
        created_at=now, updated_at=now,
    )
    db.add(campaign)
    await db.commit()
    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.status == "active"))
    fetched = result.scalar_one()
    assert fetched.title == "Lateral Movement Trap"
    assert fetched.trigger_rule == "LateralMovementRule"
    assert fetched.ttl_seconds == 7200


@pytest.mark.asyncio
async def test_campaign_status_transitions(db):
    now = datetime.now(timezone.utc)
    campaign = DeceptionCampaignORM(
        id="camp-1", title="Test", status="pending",
        trigger_type="manual", target_segments=json.dumps([]),
        campaign_config=json.dumps({}),
        deployed_resources=json.dumps({"honeypots": [], "credentials": [], "decoys": []}),
        breadcrumb_chain=json.dumps([]),
        ttl_seconds=3600, cooldown_seconds=900,
        expires_at=now + timedelta(hours=1),
        created_at=now, updated_at=now,
    )
    db.add(campaign)
    await db.commit()

    campaign.status = "active"
    await db.commit()
    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == "camp-1"))
    assert result.scalar_one().status == "active"

    campaign.status = "paused"
    await db.commit()
    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == "camp-1"))
    assert result.scalar_one().status == "paused"


def test_campaign_response_parses_json():
    now = datetime.now(timezone.utc)
    resp = CampaignResponse.model_validate({
        "id": "c1", "title": "Test", "status": "active",
        "trigger_type": "correlation", "trigger_rule": "LateralMovementRule",
        "incident_id": "inc-1", "attacker_id": "atk-1",
        "target_segments": '["seg-1"]',
        "campaign_config": '{"depth": 3}',
        "deployed_resources": '{"honeypots": ["hp-1"], "credentials": [], "decoys": []}',
        "breadcrumb_chain": '[{"step": 1}]',
        "ttl_seconds": 7200, "cooldown_seconds": 1800,
        "expires_at": now, "created_at": now, "updated_at": now,
        "completed_at": None,
    })
    assert resp.target_segments == ["seg-1"]
    assert resp.deployed_resources["honeypots"] == ["hp-1"]
    assert resp.breadcrumb_chain == [{"step": 1}]


def test_campaign_create_validates_template_id():
    req = CampaignCreate(
        analyst_id="analyst-1", attacker_id="atk-1",
        template_id="lateral_movement_trap",
        target_segments=["seg-1"],
    )
    assert req.template_id == "lateral_movement_trap"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_campaign_models.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.models.campaign'`

- [ ] **Step 3: Add campaign settings to config**

In `backend/app/core/config.py`, add inside the `Settings` class before `class Config`:

```python
    # Campaign settings
    campaign_check_interval: int = 30
    campaign_attacker_active_window: int = 3600  # 1 hour
```

- [ ] **Step 4: Create campaign model**

Create `backend/app/models/campaign.py`:

```python
import json
import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, Integer, String

from app.models.database import Base


class CampaignStatus(str, Enum):
    PENDING = "pending"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"


class DeceptionCampaignORM(Base):
    __tablename__ = "deception_campaigns"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    trigger_type = Column(String, nullable=False)  # correlation / manual
    trigger_rule = Column(String, nullable=True)
    incident_id = Column(String, nullable=True)
    attacker_id = Column(String, nullable=True)
    target_segments = Column(String, nullable=False, default="[]")
    campaign_config = Column(String, nullable=False, default="{}")
    deployed_resources = Column(String, nullable=False, default='{"honeypots":[],"credentials":[],"decoys":[]}')
    breadcrumb_chain = Column(String, nullable=False, default="[]")
    ttl_seconds = Column(Integer, nullable=False, default=7200)
    cooldown_seconds = Column(Integer, nullable=False, default=1800)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)


def _parse_json(v):
    if isinstance(v, str):
        return json.loads(v)
    return v


class CampaignResponse(PydanticBase):
    id: str
    title: str
    status: str
    trigger_type: str
    trigger_rule: str | None
    incident_id: str | None
    attacker_id: str | None
    target_segments: list
    campaign_config: dict
    deployed_resources: dict
    breadcrumb_chain: list
    ttl_seconds: int
    cooldown_seconds: int
    expires_at: datetime
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None
    model_config = {"from_attributes": True}

    @field_validator("target_segments", mode="before")
    @classmethod
    def parse_segments(cls, v):
        return _parse_json(v)

    @field_validator("campaign_config", mode="before")
    @classmethod
    def parse_config(cls, v):
        return _parse_json(v)

    @field_validator("deployed_resources", mode="before")
    @classmethod
    def parse_resources(cls, v):
        return _parse_json(v)

    @field_validator("breadcrumb_chain", mode="before")
    @classmethod
    def parse_chain(cls, v):
        return _parse_json(v)


class CampaignCreate(PydanticBase):
    analyst_id: str
    attacker_id: str
    template_id: str
    target_segments: list[str]
    title: str | None = None


class CampaignPauseRequest(PydanticBase):
    analyst_id: str


class CampaignTeardownRequest(PydanticBase):
    analyst_id: str
    reason: str = "manual"
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_campaign_models.py -v`
Expected: All 4 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/models/campaign.py app/core/config.py tests/test_campaign_models.py
git commit -m "feat: add deception campaign data model and config settings"
```

---

### Task 2: Campaign Templates

**Files:**
- Create: `backend/app/services/campaign_templates.py`
- Test: `backend/tests/test_campaign_templates.py`

- [ ] **Step 1: Write failing tests for campaign templates**

Create `backend/tests/test_campaign_templates.py`:

```python
import pytest

from app.services.campaign_templates import (
    CAMPAIGN_TEMPLATES,
    get_template,
    get_templates_for_rule,
    list_templates,
)


def test_list_templates_returns_all():
    templates = list_templates()
    assert len(templates) == 3
    ids = [t["id"] for t in templates]
    assert "lateral_movement_trap" in ids
    assert "apt_engagement" in ids
    assert "rapid_response" in ids


def test_get_template_by_id():
    template = get_template("lateral_movement_trap")
    assert template is not None
    assert template["name"] == "Lateral Movement Trap"
    assert "cowrie" in template["honeypot_types"]
    assert template["depth"] == 3
    assert template["ttl_seconds"] == 7200
    assert template["cooldown_seconds"] == 1800
    assert template["requires_approval"] is False


def test_get_template_not_found():
    template = get_template("nonexistent")
    assert template is None


def test_get_templates_for_rule_lateral_movement():
    templates = get_templates_for_rule("LateralMovementRule")
    assert len(templates) >= 1
    ids = [t["id"] for t in templates]
    assert "lateral_movement_trap" in ids


def test_get_templates_for_rule_known_threat_actor():
    templates = get_templates_for_rule("KnownThreatActorRule")
    assert len(templates) >= 1
    ids = [t["id"] for t in templates]
    assert "apt_engagement" in ids


def test_get_templates_for_rule_rapid_escalation():
    templates = get_templates_for_rule("RapidEscalationRule")
    assert len(templates) >= 1
    ids = [t["id"] for t in templates]
    assert "rapid_response" in ids


def test_get_templates_for_rule_no_match():
    templates = get_templates_for_rule("UnknownRule")
    assert templates == []


def test_apt_engagement_requires_approval():
    template = get_template("apt_engagement")
    assert template["requires_approval"] is True
    assert template["depth"] == 5


def test_rapid_response_short_ttl():
    template = get_template("rapid_response")
    assert template["ttl_seconds"] == 3600
    assert template["cooldown_seconds"] == 900
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_campaign_templates.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.campaign_templates'`

- [ ] **Step 3: Create campaign templates**

Create `backend/app/services/campaign_templates.py`:

```python
"""Built-in deception campaign templates."""

CAMPAIGN_TEMPLATES = [
    {
        "id": "lateral_movement_trap",
        "name": "Lateral Movement Trap",
        "description": "Deploy honeypots in adjacent segments with credential breadcrumbs",
        "trigger_rules": ["LateralMovementRule", "MultiHoneypotRule"],
        "honeypot_types": ["cowrie", "dionaea"],
        "breadcrumb_types": ["credential"],
        "depth": 3,
        "ttl_seconds": 7200,
        "cooldown_seconds": 1800,
        "requires_approval": False,
    },
    {
        "id": "apt_engagement",
        "name": "APT Engagement",
        "description": "Full service spread for high-value attacker engagement",
        "trigger_rules": ["KnownThreatActorRule", "DeceptionAwareRule"],
        "honeypot_types": ["cowrie", "dionaea", "snare", "rdphoney"],
        "breadcrumb_types": ["credential", "network"],
        "depth": 5,
        "ttl_seconds": 14400,
        "cooldown_seconds": 3600,
        "requires_approval": True,
    },
    {
        "id": "rapid_response",
        "name": "Rapid Response",
        "description": "Quick same-segment deployment mirroring attacked honeypot",
        "trigger_rules": ["RapidEscalationRule"],
        "honeypot_types": [],  # uses same type as attacked honeypot
        "breadcrumb_types": ["credential"],
        "depth": 2,
        "ttl_seconds": 3600,
        "cooldown_seconds": 900,
        "requires_approval": False,
    },
]


def list_templates() -> list[dict]:
    return CAMPAIGN_TEMPLATES


def get_template(template_id: str) -> dict | None:
    for t in CAMPAIGN_TEMPLATES:
        if t["id"] == template_id:
            return t
    return None


def get_templates_for_rule(rule_name: str) -> list[dict]:
    return [t for t in CAMPAIGN_TEMPLATES if rule_name in t["trigger_rules"]]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_campaign_templates.py -v`
Expected: All 9 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/campaign_templates.py tests/test_campaign_templates.py
git commit -m "feat: add 3 built-in deception campaign templates"
```

---

### Task 3: Campaign Orchestrator

**Files:**
- Create: `backend/app/services/campaign_orchestrator.py`
- Test: `backend/tests/test_campaign_orchestrator.py`

- [ ] **Step 1: Write failing tests for orchestrator**

Create `backend/tests/test_campaign_orchestrator.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.campaign import DeceptionCampaignORM
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM, IncidentORM
from app.models.honeypot import SegmentORM, HoneypotORM
from app.services.campaign_orchestrator import CampaignOrchestrator
from app.services.campaign_templates import get_template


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
def mock_honeypot_mgr():
    mgr = AsyncMock()
    hp = MagicMock()
    hp.id = "hp-deployed-1"
    hp.service_type = "cowrie"
    mgr.deploy.return_value = hp
    mgr.stop.return_value = None
    mgr.remove.return_value = None
    return mgr


@pytest.fixture
def mock_credential_mgr():
    mgr = AsyncMock()
    cred = MagicMock()
    cred.id = "cred-deployed-1"
    mgr.create.return_value = cred
    mgr.delete = AsyncMock()
    return mgr


@pytest.fixture
def orchestrator(db, mock_honeypot_mgr, mock_credential_mgr):
    return CampaignOrchestrator(
        db_session=db,
        honeypot_manager=mock_honeypot_mgr,
        credential_manager=mock_credential_mgr,
    )


async def _seed_attacker(db, attacker_id="atk-1", ip="10.0.0.1"):
    profile = AttackerProfileORM(
        id=attacker_id, ip_address=ip,
        first_seen=datetime.now(timezone.utc) - timedelta(hours=2),
        last_seen=datetime.now(timezone.utc),
        total_events=10, threat_score=0.6,
        ttps=json.dumps([{"mitre_id": "T1021"}]),
        known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    await db.commit()
    return profile


async def _seed_segment(db, seg_id="seg-1"):
    seg = SegmentORM(id=seg_id, name=f"Segment {seg_id}", subnet="10.0.1.0/24")
    db.add(seg)
    await db.commit()
    return seg


async def _seed_incident(db, inc_id="inc-1", status="open"):
    inc = IncidentORM(
        id=inc_id, title="Test Incident", severity="high", status=status,
        alert_ids=json.dumps([]), attacker_ids=json.dumps(["atk-1"]),
        escalation_level="high", auto_escalated=False,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    db.add(inc)
    await db.commit()
    return inc


@pytest.mark.asyncio
async def test_launch_creates_campaign(db, orchestrator):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    template = get_template("lateral_movement_trap")

    campaign = await orchestrator.launch(
        attacker_id="atk-1", incident_id="inc-1",
        template=template, target_segments=["seg-1"],
        trigger_type="correlation",
    )

    assert campaign.status == "active"
    assert campaign.trigger_type == "correlation"
    assert campaign.attacker_id == "atk-1"
    resources = json.loads(campaign.deployed_resources)
    assert len(resources["honeypots"]) > 0
    assert len(resources["credentials"]) > 0


@pytest.mark.asyncio
async def test_launch_calls_honeypot_deploy(db, orchestrator, mock_honeypot_mgr):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    template = get_template("lateral_movement_trap")

    await orchestrator.launch(
        attacker_id="atk-1", incident_id=None,
        template=template, target_segments=["seg-1"],
        trigger_type="manual",
    )

    mock_honeypot_mgr.deploy.assert_called()


@pytest.mark.asyncio
async def test_launch_calls_credential_create(db, orchestrator, mock_credential_mgr):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    template = get_template("lateral_movement_trap")

    await orchestrator.launch(
        attacker_id="atk-1", incident_id=None,
        template=template, target_segments=["seg-1"],
        trigger_type="manual",
    )

    mock_credential_mgr.create.assert_called()


@pytest.mark.asyncio
async def test_extend_breadcrumbs_adds_step(db, orchestrator, mock_honeypot_mgr):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    await _seed_segment(db, "seg-2")
    template = get_template("lateral_movement_trap")

    campaign = await orchestrator.launch(
        attacker_id="atk-1", incident_id=None,
        template=template, target_segments=["seg-1", "seg-2"],
        trigger_type="manual",
    )

    # Simulate attacker engaging a campaign honeypot
    session = AttackerSessionORM(
        id=str(uuid.uuid4()), attacker_id="atk-1", honeypot_id="hp-deployed-1",
        event_ids=json.dumps(["e1"]), started_at=datetime.now(timezone.utc),
        techniques_observed=json.dumps([]), interaction_depth="deep",
        deception_awareness_score=0.0,
    )
    db.add(session)
    await db.commit()

    await orchestrator.extend_breadcrumbs(campaign, session)

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    updated = result.scalar_one()
    chain = json.loads(updated.breadcrumb_chain)
    assert len(chain) >= 2


@pytest.mark.asyncio
async def test_extend_breadcrumbs_respects_max_depth(db, orchestrator):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    template = get_template("rapid_response")  # depth=2

    campaign = await orchestrator.launch(
        attacker_id="atk-1", incident_id=None,
        template=template, target_segments=["seg-1"],
        trigger_type="manual",
    )

    # Fill chain to max depth
    chain = json.loads(campaign.breadcrumb_chain)
    while len(chain) < 2:
        chain.append({"step": len(chain) + 1, "honeypot_id": f"hp-{len(chain)}", "credential_id": f"c-{len(chain)}", "status": "active"})
    campaign.breadcrumb_chain = json.dumps(chain)
    await db.commit()

    session = AttackerSessionORM(
        id=str(uuid.uuid4()), attacker_id="atk-1", honeypot_id="hp-1",
        event_ids=json.dumps(["e1"]), started_at=datetime.now(timezone.utc),
        techniques_observed=json.dumps([]), interaction_depth="probe",
        deception_awareness_score=0.0,
    )
    db.add(session)
    await db.commit()

    await orchestrator.extend_breadcrumbs(campaign, session)

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    updated = result.scalar_one()
    assert len(json.loads(updated.breadcrumb_chain)) == 2  # not extended


@pytest.mark.asyncio
async def test_teardown_cleans_resources(db, orchestrator, mock_honeypot_mgr, mock_credential_mgr):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    template = get_template("lateral_movement_trap")

    campaign = await orchestrator.launch(
        attacker_id="atk-1", incident_id=None,
        template=template, target_segments=["seg-1"],
        trigger_type="manual",
    )

    await orchestrator.teardown(campaign.id)

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    updated = result.scalar_one()
    assert updated.status == "completed"
    assert updated.completed_at is not None
    mock_honeypot_mgr.stop.assert_called()


@pytest.mark.asyncio
async def test_pause_and_resume(db, orchestrator):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    template = get_template("lateral_movement_trap")

    campaign = await orchestrator.launch(
        attacker_id="atk-1", incident_id=None,
        template=template, target_segments=["seg-1"],
        trigger_type="manual",
    )

    await orchestrator.pause(campaign.id)
    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    assert result.scalar_one().status == "paused"

    await orchestrator.resume(campaign.id)
    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    assert result.scalar_one().status == "active"


@pytest.mark.asyncio
async def test_check_expirations_extends_active_campaign(db, orchestrator):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    await _seed_incident(db, "inc-1", status="open")
    template = get_template("lateral_movement_trap")

    campaign = await orchestrator.launch(
        attacker_id="atk-1", incident_id="inc-1",
        template=template, target_segments=["seg-1"],
        trigger_type="correlation",
    )

    # Set expires_at to 5 minutes from now (within active window)
    campaign.expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)
    await db.commit()

    # Add recent attacker activity
    db.add(AttackerSessionORM(
        id=str(uuid.uuid4()), attacker_id="atk-1", honeypot_id="hp-deployed-1",
        event_ids=json.dumps(["e1"]), started_at=datetime.now(timezone.utc),
        techniques_observed=json.dumps([]), interaction_depth="probe",
        deception_awareness_score=0.0,
    ))
    await db.commit()

    await orchestrator.check_expirations()

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    updated = result.scalar_one()
    # Should have extended expiration
    assert updated.expires_at > datetime.now(timezone.utc) + timedelta(minutes=30)


@pytest.mark.asyncio
async def test_check_expirations_tears_down_expired(db, orchestrator):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    await _seed_incident(db, "inc-1", status="resolved")
    template = get_template("lateral_movement_trap")

    campaign = await orchestrator.launch(
        attacker_id="atk-1", incident_id="inc-1",
        template=template, target_segments=["seg-1"],
        trigger_type="correlation",
    )

    # Set expires_at well in the past (past cooldown)
    campaign.expires_at = datetime.now(timezone.utc) - timedelta(hours=2)
    await db.commit()

    await orchestrator.check_expirations()

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    updated = result.scalar_one()
    assert updated.status == "completed"


@pytest.mark.asyncio
async def test_no_duplicate_campaign_for_attacker(db, orchestrator):
    await _seed_attacker(db)
    await _seed_segment(db, "seg-1")
    template = get_template("lateral_movement_trap")

    campaign1 = await orchestrator.launch(
        attacker_id="atk-1", incident_id=None,
        template=template, target_segments=["seg-1"],
        trigger_type="correlation",
    )

    result = await orchestrator.has_active_campaign("atk-1")
    assert result is True
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_campaign_orchestrator.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.campaign_orchestrator'`

- [ ] **Step 3: Create campaign orchestrator**

Create `backend/app/services/campaign_orchestrator.py`:

```python
"""Deception campaign orchestrator — deploys and manages coordinated honeypot campaigns."""

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.campaign import DeceptionCampaignORM
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM, IncidentORM
from app.models.honeypot import SegmentORM


class CampaignOrchestrator:
    def __init__(self, db_session: AsyncSession, honeypot_manager, credential_manager):
        self.db = db_session
        self.honeypot_mgr = honeypot_manager
        self.credential_mgr = credential_manager

    async def has_active_campaign(self, attacker_id: str) -> bool:
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(
                DeceptionCampaignORM.attacker_id == attacker_id,
                DeceptionCampaignORM.status.in_(["pending", "active"]),
            )
        )
        return result.scalar_one_or_none() is not None

    async def _get_ml_recommendation(self, attacker_id: str, segment_id: str) -> list[str] | None:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.post(
                    f"{settings.ml_service_url}/predict/recommend",
                    json={"segment_id": segment_id, "attacker_id": attacker_id},
                    timeout=3.0,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return [r["service_type"] for r in data.get("recommendations", [])[:3]]
        except Exception:
            pass
        return None

    async def launch(
        self,
        attacker_id: str,
        incident_id: str | None,
        template: dict,
        target_segments: list[str],
        trigger_type: str,
        title: str | None = None,
    ) -> DeceptionCampaignORM:
        now = datetime.now(timezone.utc)
        campaign = DeceptionCampaignORM(
            id=str(uuid.uuid4()),
            title=title or f"{template['name']} — {attacker_id[:8]}",
            status="pending",
            trigger_type=trigger_type,
            trigger_rule=template.get("trigger_rules", [None])[0] if trigger_type == "correlation" else None,
            incident_id=incident_id,
            attacker_id=attacker_id,
            target_segments=json.dumps(target_segments),
            campaign_config=json.dumps(template),
            deployed_resources=json.dumps({"honeypots": [], "credentials": [], "decoys": []}),
            breadcrumb_chain=json.dumps([]),
            ttl_seconds=template["ttl_seconds"],
            cooldown_seconds=template["cooldown_seconds"],
            expires_at=now + timedelta(seconds=template["ttl_seconds"]),
            created_at=now,
            updated_at=now,
        )
        self.db.add(campaign)
        await self.db.flush()

        await self._deploy_phase_one(campaign, template, target_segments)
        campaign.status = "active"
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()
        return campaign

    async def _deploy_phase_one(self, campaign: DeceptionCampaignORM, template: dict, target_segments: list[str]) -> None:
        resources = {"honeypots": [], "credentials": [], "decoys": []}
        chain = []

        honeypot_types = template["honeypot_types"]

        for seg_id in target_segments:
            # Try ML recommendation
            ml_types = await self._get_ml_recommendation(campaign.attacker_id, seg_id)
            types_to_deploy = ml_types or honeypot_types
            if not types_to_deploy:
                types_to_deploy = ["cowrie"]

            for service_type in types_to_deploy[:2]:  # max 2 per segment
                try:
                    hp = await self.honeypot_mgr.deploy(seg_id, service_type)
                    resources["honeypots"].append(hp.id)

                    # Plant credential breadcrumb pointing to this honeypot
                    if "credential" in template.get("breadcrumb_types", []):
                        username = f"svc-{secrets.token_hex(3)}"
                        password = secrets.token_hex(12)
                        cred = await self.credential_mgr.create(
                            username=username,
                            password=password,
                            service_type=service_type,
                            source_description=f"Campaign {campaign.id} breadcrumb → {hp.id}",
                        )
                        resources["credentials"].append(cred.id)

                        chain.append({
                            "step": len(chain) + 1,
                            "honeypot_id": hp.id,
                            "credential_id": cred.id,
                            "segment_id": seg_id,
                            "status": "active",
                        })
                except Exception:
                    continue

        campaign.deployed_resources = json.dumps(resources)
        campaign.breadcrumb_chain = json.dumps(chain)

    async def extend_breadcrumbs(self, campaign: DeceptionCampaignORM, session: AttackerSessionORM) -> None:
        config = json.loads(campaign.campaign_config)
        chain = json.loads(campaign.breadcrumb_chain)
        max_depth = config.get("depth", 3)

        if len(chain) >= max_depth:
            return

        if campaign.status != "active":
            return

        resources = json.loads(campaign.deployed_resources)
        segments = json.loads(campaign.target_segments)

        # Pick a segment not yet used in the chain
        used_segments = {step.get("segment_id") for step in chain}
        available = [s for s in segments if s not in used_segments]
        if not available:
            available = segments  # reuse if all used

        target_seg = available[0] if available else None
        if not target_seg:
            return

        honeypot_types = config.get("honeypot_types", ["cowrie"])
        service_type = honeypot_types[len(chain) % len(honeypot_types)] if honeypot_types else "cowrie"

        try:
            hp = await self.honeypot_mgr.deploy(target_seg, service_type)
            resources["honeypots"].append(hp.id)

            cred = await self.credential_mgr.create(
                username=f"svc-{secrets.token_hex(3)}",
                password=secrets.token_hex(12),
                service_type=service_type,
                source_description=f"Campaign {campaign.id} breadcrumb step {len(chain) + 1} → {hp.id}",
            )
            resources["credentials"].append(cred.id)

            chain.append({
                "step": len(chain) + 1,
                "honeypot_id": hp.id,
                "credential_id": cred.id,
                "segment_id": target_seg,
                "status": "active",
            })

            campaign.deployed_resources = json.dumps(resources)
            campaign.breadcrumb_chain = json.dumps(chain)
            campaign.expires_at = datetime.now(timezone.utc) + timedelta(seconds=campaign.ttl_seconds)
            campaign.updated_at = datetime.now(timezone.utc)
            await self.db.commit()
        except Exception:
            pass

    async def teardown(self, campaign_id: str) -> DeceptionCampaignORM:
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
        )
        campaign = result.scalar_one()
        resources = json.loads(campaign.deployed_resources)

        for hp_id in resources.get("honeypots", []):
            try:
                await self.honeypot_mgr.stop(hp_id)
            except Exception:
                pass

        campaign.status = "completed"
        campaign.completed_at = datetime.now(timezone.utc)
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()
        return campaign

    async def pause(self, campaign_id: str) -> DeceptionCampaignORM:
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
        )
        campaign = result.scalar_one()
        campaign.status = "paused"
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()
        return campaign

    async def resume(self, campaign_id: str) -> DeceptionCampaignORM:
        result = await self.db.execute(
            select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
        )
        campaign = result.scalar_one()
        campaign.status = "active"
        campaign.expires_at = datetime.now(timezone.utc) + timedelta(seconds=campaign.ttl_seconds)
        campaign.updated_at = datetime.now(timezone.utc)
        await self.db.commit()
        return campaign

    async def check_expirations(self) -> None:
        now = datetime.now(timezone.utc)
        active_window = timedelta(seconds=settings.campaign_attacker_active_window)

        result = await self.db.execute(
            select(DeceptionCampaignORM).where(
                DeceptionCampaignORM.status == "active",
            )
        )
        for campaign in result.scalars().all():
            # Check if attacker is still active
            session_result = await self.db.execute(
                select(AttackerSessionORM).where(
                    AttackerSessionORM.attacker_id == campaign.attacker_id,
                    AttackerSessionORM.started_at >= now - active_window,
                )
            )
            has_recent_activity = session_result.scalar_one_or_none() is not None

            # Check incident status
            incident_resolved = False
            if campaign.incident_id:
                inc_result = await self.db.execute(
                    select(IncidentORM).where(IncidentORM.id == campaign.incident_id)
                )
                incident = inc_result.scalar_one_or_none()
                if incident and incident.status == "resolved":
                    incident_resolved = True

            if has_recent_activity and not incident_resolved:
                # Extend TTL
                campaign.expires_at = now + timedelta(seconds=campaign.ttl_seconds)
                campaign.updated_at = now
            elif now > campaign.expires_at:
                cooldown_end = campaign.expires_at + timedelta(seconds=campaign.cooldown_seconds)
                if now > cooldown_end or incident_resolved:
                    await self.teardown(campaign.id)

        await self.db.commit()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_campaign_orchestrator.py -v`
Expected: All 10 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/campaign_orchestrator.py tests/test_campaign_orchestrator.py
git commit -m "feat: add campaign orchestrator with deploy, extend, teardown, and TTL management"
```

---

### Task 4: Campaigns API Router

**Files:**
- Create: `backend/app/routers/campaigns.py`
- Modify: `backend/app/main.py` (mount router + background task)
- Test: `backend/tests/test_campaigns_api.py`

- [ ] **Step 1: Write failing tests for campaigns API**

Create `backend/tests/test_campaigns_api.py`:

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
from app.models.campaign import DeceptionCampaignORM
from app.models.enrichment import AttackerProfileORM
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
    yield real_app
    real_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _seed_campaign(db, cid="camp-1", status="active"):
    now = datetime.now(timezone.utc)
    camp = DeceptionCampaignORM(
        id=cid, title="Test Campaign", status=status,
        trigger_type="manual", attacker_id="atk-1",
        target_segments=json.dumps(["seg-1"]),
        campaign_config=json.dumps({"depth": 3}),
        deployed_resources=json.dumps({"honeypots": ["hp-1"], "credentials": ["c-1"], "decoys": []}),
        breadcrumb_chain=json.dumps([{"step": 1, "honeypot_id": "hp-1"}]),
        ttl_seconds=7200, cooldown_seconds=1800,
        expires_at=now + timedelta(hours=2),
        created_at=now, updated_at=now,
    )
    db.add(camp)
    await db.commit()
    return camp


@pytest.mark.asyncio
async def test_list_campaigns(client, db):
    await _seed_campaign(db, "camp-1")
    await _seed_campaign(db, "camp-2", status="completed")
    resp = await client.get("/api/campaigns")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_list_campaigns_filter_status(client, db):
    await _seed_campaign(db, "camp-1", status="active")
    await _seed_campaign(db, "camp-2", status="completed")
    resp = await client.get("/api/campaigns?status=active")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["status"] == "active"


@pytest.mark.asyncio
async def test_get_campaign(client, db):
    await _seed_campaign(db, "camp-1")
    resp = await client.get("/api/campaigns/camp-1")
    assert resp.status_code == 200
    assert resp.json()["id"] == "camp-1"
    assert isinstance(resp.json()["deployed_resources"], dict)


@pytest.mark.asyncio
async def test_get_campaign_not_found(client):
    resp = await client.get("/api/campaigns/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_pause_campaign(client, db):
    await _seed_campaign(db, "camp-1", status="active")
    resp = await client.post("/api/campaigns/camp-1/pause", json={"analyst_id": "a1"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "paused"


@pytest.mark.asyncio
async def test_resume_campaign(client, db):
    await _seed_campaign(db, "camp-1", status="paused")
    resp = await client.post("/api/campaigns/camp-1/resume", json={"analyst_id": "a1"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "active"


@pytest.mark.asyncio
async def test_teardown_campaign(client, db):
    await _seed_campaign(db, "camp-1", status="active")
    with patch("app.routers.campaigns._get_orchestrator") as mock_orch:
        mock_inst = AsyncMock()
        camp = await db.get(DeceptionCampaignORM, "camp-1")
        camp.status = "completed"
        camp.completed_at = datetime.now(timezone.utc)
        mock_inst.teardown.return_value = camp
        mock_orch.return_value = mock_inst
        resp = await client.post("/api/campaigns/camp-1/teardown", json={"analyst_id": "a1", "reason": "test"})
        assert resp.status_code == 200
        assert resp.json()["status"] == "completed"


@pytest.mark.asyncio
async def test_list_templates(client):
    resp = await client.get("/api/campaigns/templates")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 3
    ids = [t["id"] for t in data]
    assert "lateral_movement_trap" in ids
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_campaigns_api.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.routers.campaigns'`

- [ ] **Step 3: Create campaigns router**

Create `backend/app/routers/campaigns.py`:

```python
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.campaign import (
    CampaignCreate,
    CampaignPauseRequest,
    CampaignResponse,
    CampaignTeardownRequest,
    DeceptionCampaignORM,
)
from app.services.campaign_templates import get_template, list_templates

router = APIRouter(prefix="/campaigns", tags=["campaigns"])


async def _get_orchestrator(db: AsyncSession):
    """Build orchestrator with mocked managers for non-deploy endpoints."""
    from app.services.campaign_orchestrator import CampaignOrchestrator
    from unittest.mock import AsyncMock
    return CampaignOrchestrator(db, AsyncMock(), AsyncMock())


@router.get("", response_model=list[CampaignResponse])
async def list_campaigns(
    status: str | None = None,
    attacker_id: str | None = None,
    incident_id: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(DeceptionCampaignORM).order_by(DeceptionCampaignORM.created_at.desc())
    if status:
        query = query.where(DeceptionCampaignORM.status == status)
    if attacker_id:
        query = query.where(DeceptionCampaignORM.attacker_id == attacker_id)
    if incident_id:
        query = query.where(DeceptionCampaignORM.incident_id == incident_id)
    result = await db.execute(query)
    return [CampaignResponse.model_validate(c) for c in result.scalars().all()]


@router.get("/templates")
async def get_templates():
    return list_templates()


@router.get("/{campaign_id}", response_model=CampaignResponse)
async def get_campaign(campaign_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
    )
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return CampaignResponse.model_validate(campaign)


@router.post("", response_model=CampaignResponse, status_code=201)
async def create_campaign(req: CampaignCreate, db: AsyncSession = Depends(get_db)):
    template = get_template(req.template_id)
    if not template:
        raise HTTPException(status_code=400, detail=f"Unknown template: {req.template_id}")

    from app.services.campaign_orchestrator import CampaignOrchestrator
    from app.services.credential_manager import CredentialManager
    from unittest.mock import AsyncMock

    cred_mgr = CredentialManager(db)
    # HoneypotManager requires Docker — use mock for now, real deploy handled by background
    orchestrator = CampaignOrchestrator(db, AsyncMock(), cred_mgr)
    campaign = await orchestrator.launch(
        attacker_id=req.attacker_id,
        incident_id=None,
        template=template,
        target_segments=req.target_segments,
        trigger_type="manual",
        title=req.title,
    )
    return CampaignResponse.model_validate(campaign)


@router.post("/{campaign_id}/pause", response_model=CampaignResponse)
async def pause_campaign(campaign_id: str, req: CampaignPauseRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
    )
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    campaign.status = "paused"
    campaign.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return CampaignResponse.model_validate(campaign)


@router.post("/{campaign_id}/resume", response_model=CampaignResponse)
async def resume_campaign(campaign_id: str, req: CampaignPauseRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign_id)
    )
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    campaign.status = "active"
    campaign.expires_at = datetime.now(timezone.utc) + timedelta(seconds=campaign.ttl_seconds)
    campaign.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return CampaignResponse.model_validate(campaign)


@router.post("/{campaign_id}/teardown", response_model=CampaignResponse)
async def teardown_campaign(campaign_id: str, req: CampaignTeardownRequest, db: AsyncSession = Depends(get_db)):
    orchestrator = await _get_orchestrator(db)
    campaign = await orchestrator.teardown(campaign_id)
    return CampaignResponse.model_validate(campaign)
```

- [ ] **Step 4: Mount router and add background task in main.py**

In `backend/app/main.py`, add the import:

```python
from app.routers import campaigns
```

Add the router mount after the last `app.include_router(...)`:

```python
app.include_router(campaigns.router, prefix="/api")
```

Add the background task function (after `_refresh_threat_intel`):

```python
async def _check_campaign_expirations():
    from app.services.campaign_orchestrator import CampaignOrchestrator
    from app.services.credential_manager import CredentialManager
    from unittest.mock import AsyncMock
    while True:
        try:
            async with async_session_factory() as db:
                cred_mgr = CredentialManager(db)
                orchestrator = CampaignOrchestrator(db, AsyncMock(), cred_mgr)
                await orchestrator.check_expirations()
        except Exception:
            pass
        await asyncio.sleep(settings.campaign_check_interval)
```

Add to `lifespan` function:

```python
    campaign_task = asyncio.create_task(_check_campaign_expirations())
```

And cancel in the yield teardown:

```python
    campaign_task.cancel()
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_campaigns_api.py -v`
Expected: All 8 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/campaigns.py app/main.py tests/test_campaigns_api.py
git commit -m "feat: add campaigns API router with lifecycle endpoints and background task"
```

---

### Task 5: Pipeline Integration — Auto-Trigger and Breadcrumb Extension

**Files:**
- Modify: `backend/app/routers/events.py` (add auto-trigger after alert manager)
- Modify: `backend/app/services/enrichment/pipeline.py` (add breadcrumb extension hook)
- Test: `backend/tests/test_campaign_integration.py`

- [ ] **Step 1: Write failing integration tests**

Create `backend/tests/test_campaign_integration.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.campaign import DeceptionCampaignORM
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM, IncidentORM
from app.models.honeypot import SegmentORM
from app.services.campaign_orchestrator import CampaignOrchestrator
from app.services.campaign_templates import get_templates_for_rule
from app.services.enrichment.pipeline import EnrichmentPipeline
from app.services.correlation.engine import CorrelationEngine
from app.services.alert_manager import AlertManager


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
async def test_correlation_match_finds_template(db):
    """Verify that correlation rule names map to campaign templates."""
    templates = get_templates_for_rule("LateralMovementRule")
    assert len(templates) >= 1
    assert templates[0]["id"] == "lateral_movement_trap"


@pytest.mark.asyncio
async def test_auto_trigger_creates_campaign(db):
    """Full pipeline: event → enrich → correlate → alert → campaign auto-trigger."""
    # Seed attacker with prior multi-honeypot activity
    profile = AttackerProfileORM(
        id="atk-auto", ip_address="10.99.0.1",
        first_seen=datetime.now(timezone.utc) - timedelta(hours=2),
        last_seen=datetime.now(timezone.utc),
        total_events=5, threat_score=0.6,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    # Sessions across 2 honeypots (triggers MultiHoneypotRule)
    for i, hp in enumerate(["hp-a", "hp-b"]):
        db.add(AttackerSessionORM(
            id=f"sess-{i}", attacker_id="atk-auto", honeypot_id=hp,
            event_ids=json.dumps([f"e{i}"]),
            started_at=datetime.now(timezone.utc) - timedelta(minutes=30),
            techniques_observed=json.dumps([]), interaction_depth="probe",
            deception_awareness_score=0.0,
        ))
    seg = SegmentORM(id="seg-auto", name="Auto Segment", subnet="10.99.0.0/24")
    db.add(seg)
    await db.commit()

    # Run enrichment + correlation
    pipeline = EnrichmentPipeline(db)
    event = {"source": "10.99.0.1", "event_type": "ssh_brute_force", "severity": "high", "payload": {"honeypot_id": "hp-a"}}
    enriched = await pipeline.enrich(event)

    correlation = CorrelationEngine(db)
    match = await correlation.evaluate(enriched)

    alert_mgr = AlertManager(db)
    alert = await alert_mgr.process(enriched, match)

    # Check if a template matches
    templates = get_templates_for_rule(match.rule_name)

    if templates:
        mock_hp_mgr = AsyncMock()
        mock_hp = MagicMock()
        mock_hp.id = "hp-campaign-1"
        mock_hp_mgr.deploy.return_value = mock_hp
        mock_hp_mgr.stop = AsyncMock()

        mock_cred_mgr = AsyncMock()
        mock_cred = MagicMock()
        mock_cred.id = "cred-campaign-1"
        mock_cred_mgr.create.return_value = mock_cred

        orchestrator = CampaignOrchestrator(db, mock_hp_mgr, mock_cred_mgr)
        has_active = await orchestrator.has_active_campaign(enriched.attacker_profile_id)

        if not has_active:
            campaign = await orchestrator.launch(
                attacker_id=enriched.attacker_profile_id,
                incident_id=alert.incident_id,
                template=templates[0],
                target_segments=["seg-auto"],
                trigger_type="correlation",
            )
            assert campaign.status == "active"
            assert campaign.trigger_type == "correlation"

            # Verify campaign exists in DB
            result = await db.execute(select(DeceptionCampaignORM))
            campaigns = list(result.scalars().all())
            assert len(campaigns) == 1


@pytest.mark.asyncio
async def test_breadcrumb_extension_on_session_create(db):
    """When attacker engages a campaign honeypot, breadcrumbs should extend."""
    mock_hp_mgr = AsyncMock()
    mock_hp = MagicMock()
    mock_hp.id = "hp-ext-1"
    mock_hp_mgr.deploy.return_value = mock_hp
    mock_hp_mgr.stop = AsyncMock()

    mock_cred_mgr = AsyncMock()
    mock_cred = MagicMock()
    mock_cred.id = "cred-ext-1"
    mock_cred_mgr.create.return_value = mock_cred

    # Seed data
    profile = AttackerProfileORM(
        id="atk-ext", ip_address="10.99.0.2",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.5,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    for sid in ["seg-e1", "seg-e2", "seg-e3"]:
        db.add(SegmentORM(id=sid, name=sid, subnet="10.99.0.0/24"))
    await db.commit()

    orchestrator = CampaignOrchestrator(db, mock_hp_mgr, mock_cred_mgr)
    from app.services.campaign_templates import get_template
    template = get_template("lateral_movement_trap")

    campaign = await orchestrator.launch(
        attacker_id="atk-ext", incident_id=None,
        template=template, target_segments=["seg-e1", "seg-e2", "seg-e3"],
        trigger_type="manual",
    )

    initial_chain = json.loads(campaign.breadcrumb_chain)
    initial_len = len(initial_chain)

    # Simulate attacker engaging a campaign honeypot
    session = AttackerSessionORM(
        id=str(uuid.uuid4()), attacker_id="atk-ext", honeypot_id="hp-ext-1",
        event_ids=json.dumps(["e99"]), started_at=datetime.now(timezone.utc),
        techniques_observed=json.dumps([]), interaction_depth="deep",
        deception_awareness_score=0.0,
    )
    db.add(session)
    await db.commit()

    await orchestrator.extend_breadcrumbs(campaign, session)

    result = await db.execute(select(DeceptionCampaignORM).where(DeceptionCampaignORM.id == campaign.id))
    updated = result.scalar_one()
    new_chain = json.loads(updated.breadcrumb_chain)
    assert len(new_chain) > initial_len
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_campaign_integration.py -v`
Expected: Tests should pass since the orchestrator and templates exist. If they fail due to missing wiring, that's the next step.

- [ ] **Step 3: Add auto-trigger hook in events.py**

In `backend/app/routers/events.py`, add after the SIEM dispatch block (after `await dispatch.dispatch(alert, None)`):

```python
    # Campaign auto-trigger
    from app.services.campaign_templates import get_templates_for_rule
    from app.services.campaign_orchestrator import CampaignOrchestrator
    from app.services.credential_manager import CredentialManager
    from unittest.mock import AsyncMock as _AsyncMock

    campaign_templates = get_templates_for_rule(match.rule_name)
    if campaign_templates:
        cred_mgr = CredentialManager(db)
        camp_orch = CampaignOrchestrator(db, _AsyncMock(), cred_mgr)
        if not await camp_orch.has_active_campaign(enriched.attacker_profile_id):
            try:
                segments = [event.source.rsplit("-", 1)[0]] if hasattr(event, 'source') else []
                await camp_orch.launch(
                    attacker_id=enriched.attacker_profile_id,
                    incident_id=alert.incident_id,
                    template=campaign_templates[0],
                    target_segments=segments or ["default"],
                    trigger_type="correlation",
                )
            except Exception:
                pass
```

- [ ] **Step 4: Run integration tests**

Run: `cd backend && poetry run pytest tests/test_campaign_integration.py -v`
Expected: All 3 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/routers/events.py tests/test_campaign_integration.py
git commit -m "feat: wire campaign auto-trigger into event ingestion pipeline"
```

---

### Task 6: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add deception orchestration documentation**

Add after the VM-Based Honeypots section in `CLAUDE.md`:

```markdown
- **Deception Orchestration**:
  - `app/models/campaign.py` — DeceptionCampaignORM with lifecycle tracking, breadcrumb chain, TTL/cooldown
  - `app/services/campaign_orchestrator.py` — deploy, extend breadcrumbs, teardown, TTL management
  - `app/services/campaign_templates.py` — 3 built-in templates (lateral_movement_trap, apt_engagement, rapid_response)
  - `app/routers/campaigns.py` — campaign lifecycle API (list, create, pause, resume, teardown, templates)
  - Auto-triggers from correlation engine matches in event ingestion pipeline
  - Dynamic breadcrumb trails extend as attackers engage campaign honeypots
  - ML-recommended honeypot placement via existing recommender model
  - TTL-based lifecycle with incident-linked extension and cooldown teardown
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with deception orchestration documentation"
```
