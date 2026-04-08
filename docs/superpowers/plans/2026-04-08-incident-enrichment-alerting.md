# Incident Enrichment & Alerting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a 4-stage enrichment pipeline (Enrichment -> Correlation -> Alert Management -> SIEM Dispatch) that transforms raw honeypot events into actionable intelligence with attacker profiling, MITRE ATT&CK TTP mapping, and pluggable SIEM connectors.

**Architecture:** Pipeline of independent services following existing service-per-concern pattern. Each stage is a separate service module with its own models. Events from `POST /api/events` flow through enrichment providers, correlation rules, alert dedup/aggregation, and SIEM dispatch. Four new API routers (alerts, incidents, attackers, siem) expose lifecycle management.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy async, Pydantic v2, httpx, asyncio

---

## File Structure

```
backend/app/
  models/
    enrichment.py              # All new ORM models + Pydantic schemas
  services/
    enrichment/
      __init__.py              # Re-exports EnrichmentPipeline
      pipeline.py              # EnrichmentPipeline orchestrator
      providers.py             # GeoIPProvider, HistoricalProvider, ThreatIntelProvider, TTPClassifier
    correlation/
      __init__.py              # Re-exports CorrelationEngine
      engine.py                # CorrelationEngine
      rules.py                 # 5 built-in correlation rules
    alert_manager.py           # Alert dedup, aggregation, incident grouping, feedback loop
    siem/
      __init__.py              # Re-exports DispatchRouter
      connectors.py            # Base + 4 SIEM connectors
      dispatch_router.py       # Routes alerts to connectors
  routers/
    alerts.py                  # Alert lifecycle API
    incidents.py               # Incident management API
    attackers.py               # Attacker intelligence API
    siem.py                    # SIEM connector management API
  core/
    config.py                  # (modify) Add enrichment/alerting settings
backend/tests/
  test_enrichment_models.py    # Model + schema tests
  test_enrichment_pipeline.py  # Enrichment provider tests
  test_correlation.py          # Correlation engine + rule tests
  test_alert_manager.py        # Alert lifecycle tests
  test_siem_connectors.py      # SIEM connector tests
  test_alerts_api.py           # Alerts router integration tests
  test_incidents_api.py        # Incidents router integration tests
  test_attackers_api.py        # Attackers router integration tests
  test_siem_api.py             # SIEM router integration tests
```

---

### Task 1: Data Models and Schemas

**Files:**
- Create: `backend/app/models/enrichment.py`
- Modify: `backend/app/core/config.py:4-50` (add enrichment settings)
- Test: `backend/tests/test_enrichment_models.py`

- [ ] **Step 1: Write failing test for enrichment models**

Create `backend/tests/test_enrichment_models.py`:

```python
import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import (
    AlertORM, AlertResponse, AlertStatus, AttackerProfileORM,
    AttackerProfileResponse, AttackerSessionORM, AttackerSessionResponse,
    IncidentORM, IncidentResponse, IncidentStatus, InteractionDepth,
    SIEMConnectorConfigORM, SIEMConnectorResponse,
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
async def test_attacker_profile_crud(db):
    profile = AttackerProfileORM(
        id=str(uuid.uuid4()), ip_address="192.168.1.100",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.5,
        geo_country="US", geo_city="New York", geo_asn="AS15169",
        ttps=json.dumps([{"mitre_id": "T1110.001", "confidence": 0.9}]),
        known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    await db.commit()
    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "192.168.1.100"))
    fetched = result.scalar_one()
    assert fetched.threat_score == 0.5
    assert fetched.geo_country == "US"


@pytest.mark.asyncio
async def test_attacker_profile_unique_ip(db):
    pid = str(uuid.uuid4())
    p1 = AttackerProfileORM(
        id=pid, ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.0,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(p1)
    await db.commit()
    p2 = AttackerProfileORM(
        id=str(uuid.uuid4()), ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.0,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(p2)
    with pytest.raises(Exception):
        await db.commit()


@pytest.mark.asyncio
async def test_attacker_session_crud(db):
    profile = AttackerProfileORM(
        id="profile-1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.0,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    await db.commit()
    session = AttackerSessionORM(
        id=str(uuid.uuid4()), attacker_id="profile-1", honeypot_id="hp-1",
        event_ids=json.dumps(["evt-1", "evt-2"]),
        started_at=datetime.now(timezone.utc),
        techniques_observed=json.dumps([{"mitre_id": "T1110.001"}]),
        interaction_depth="deep", deception_awareness_score=0.3,
    )
    db.add(session)
    await db.commit()
    result = await db.execute(select(AttackerSessionORM).where(AttackerSessionORM.attacker_id == "profile-1"))
    fetched = result.scalar_one()
    assert fetched.interaction_depth == "deep"
    assert fetched.deception_awareness_score == 0.3


@pytest.mark.asyncio
async def test_alert_crud(db):
    alert = AlertORM(
        id=str(uuid.uuid4()), title="SSH brute force detected",
        severity="high", status="open",
        source_event_ids=json.dumps(["evt-1"]),
        enrichment_data=json.dumps({"geo": "US"}),
        correlation_rule="KnownThreatActorRule",
        dedup_hash="abc123",
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    db.add(alert)
    await db.commit()
    result = await db.execute(select(AlertORM).where(AlertORM.status == "open"))
    fetched = result.scalar_one()
    assert fetched.title == "SSH brute force detected"
    assert fetched.severity == "high"


@pytest.mark.asyncio
async def test_incident_crud(db):
    incident = IncidentORM(
        id=str(uuid.uuid4()), title="Multi-honeypot attack campaign",
        severity="critical", status="open",
        alert_ids=json.dumps(["alert-1", "alert-2"]),
        attacker_ids=json.dumps(["profile-1"]),
        escalation_level="critical", auto_escalated=True,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    db.add(incident)
    await db.commit()
    result = await db.execute(select(IncidentORM).where(IncidentORM.severity == "critical"))
    fetched = result.scalar_one()
    assert fetched.auto_escalated is True


@pytest.mark.asyncio
async def test_siem_connector_config_crud(db):
    connector = SIEMConnectorConfigORM(
        id=str(uuid.uuid4()), name="Splunk Prod",
        connector_type="splunk_hec",
        config=json.dumps({"endpoint": "https://splunk.example.com:8088", "token": "abc"}),
        enabled=True, health_status="healthy", error_count=0,
    )
    db.add(connector)
    await db.commit()
    result = await db.execute(select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.name == "Splunk Prod"))
    fetched = result.scalar_one()
    assert fetched.connector_type == "splunk_hec"


def test_attacker_profile_response_parses_json():
    resp = AttackerProfileResponse.model_validate({
        "id": "p1", "ip_address": "1.2.3.4",
        "first_seen": datetime.now(timezone.utc), "last_seen": datetime.now(timezone.utc),
        "total_events": 5, "threat_score": 0.7,
        "geo_country": "US", "geo_city": "NYC", "geo_asn": "AS1",
        "ttps": '[{"mitre_id": "T1110"}]',
        "known_threat_intel": '{"abuseipdb": {"score": 90}}',
        "is_known_malicious": True, "false_positive": False, "notes": None,
    })
    assert resp.ttps == [{"mitre_id": "T1110"}]
    assert resp.known_threat_intel["abuseipdb"]["score"] == 90


def test_alert_response_parses_json():
    resp = AlertResponse.model_validate({
        "id": "a1", "title": "Test", "severity": "high", "status": "open",
        "source_event_ids": '["e1"]',
        "attacker_id": None, "incident_id": None,
        "enrichment_data": '{"geo": "US"}',
        "correlation_rule": "rule1", "dedup_hash": "h1",
        "created_at": datetime.now(timezone.utc), "updated_at": datetime.now(timezone.utc),
        "acknowledged_by": None, "resolved_by": None, "suppressed_until": None,
    })
    assert resp.source_event_ids == ["e1"]
    assert resp.enrichment_data["geo"] == "US"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_enrichment_models.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.models.enrichment'`

- [ ] **Step 3: Add enrichment settings to config**

In `backend/app/core/config.py`, add these fields inside the `Settings` class before `class Config`:

```python
    # Enrichment settings
    threat_intel_cache_ttl: int = 86400  # 24 hours
    threat_intel_timeout: float = 5.0
    threat_intel_circuit_breaker_threshold: int = 5
    threat_intel_circuit_breaker_cooldown: int = 300  # 5 minutes

    # Alert settings
    alert_dedup_window_seconds: int = 300  # 5 minute buckets
    alert_auto_escalation_threshold: int = 3  # high alerts before auto-critical

    # SIEM settings
    siem_dispatch_interval: int = 15
    siem_max_retries: int = 3
    siem_retry_backoff_base: float = 1.0
    siem_unhealthy_threshold: int = 5

    # Incident auto-escalation check interval
    incident_escalation_interval: int = 30
```

- [ ] **Step 4: Create enrichment models**

Create `backend/app/models/enrichment.py`:

```python
import json
import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel as PydanticBase, field_validator
from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String

from app.models.database import Base


class InteractionDepth(str, Enum):
    PROBE = "probe"
    SHALLOW = "shallow"
    DEEP = "deep"
    PERSISTENT = "persistent"


class AlertStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"


class AttackerProfileORM(Base):
    __tablename__ = "attacker_profiles"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    ip_address = Column(String, nullable=False, unique=True)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    total_events = Column(Integer, nullable=False, default=0)
    threat_score = Column(Float, nullable=False, default=0.0)
    geo_country = Column(String, nullable=True)
    geo_city = Column(String, nullable=True)
    geo_asn = Column(String, nullable=True)
    ttps = Column(String, nullable=False, default="[]")
    known_threat_intel = Column(String, nullable=False, default="{}")
    is_known_malicious = Column(Boolean, nullable=False, default=False)
    false_positive = Column(Boolean, nullable=False, default=False)
    notes = Column(String, nullable=True)


class AttackerSessionORM(Base):
    __tablename__ = "attacker_sessions"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    attacker_id = Column(String, nullable=False)
    honeypot_id = Column(String, nullable=False)
    event_ids = Column(String, nullable=False, default="[]")
    started_at = Column(DateTime, nullable=False)
    ended_at = Column(DateTime, nullable=True)
    techniques_observed = Column(String, nullable=False, default="[]")
    interaction_depth = Column(String, nullable=False, default="probe")
    deception_awareness_score = Column(Float, nullable=False, default=0.0)


class AlertORM(Base):
    __tablename__ = "alerts"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    status = Column(String, nullable=False, default="open")
    source_event_ids = Column(String, nullable=False, default="[]")
    attacker_id = Column(String, nullable=True)
    incident_id = Column(String, nullable=True)
    enrichment_data = Column(String, nullable=False, default="{}")
    correlation_rule = Column(String, nullable=False)
    dedup_hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    acknowledged_by = Column(String, nullable=True)
    resolved_by = Column(String, nullable=True)
    suppressed_until = Column(DateTime, nullable=True)


class IncidentORM(Base):
    __tablename__ = "incidents"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    status = Column(String, nullable=False, default="open")
    alert_ids = Column(String, nullable=False, default="[]")
    attacker_ids = Column(String, nullable=False, default="[]")
    escalation_level = Column(String, nullable=False, default="low")
    auto_escalated = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    resolved_at = Column(DateTime, nullable=True)
    resolution_notes = Column(String, nullable=True)


class SIEMConnectorConfigORM(Base):
    __tablename__ = "siem_connectors"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    connector_type = Column(String, nullable=False)
    config = Column(String, nullable=False, default="{}")
    enabled = Column(Boolean, nullable=False, default=True)
    health_status = Column(String, nullable=False, default="healthy")
    last_dispatch_at = Column(DateTime, nullable=True)
    error_count = Column(Integer, nullable=False, default=0)


# --- Pydantic Schemas ---

def _parse_json_field(v):
    if isinstance(v, str):
        return json.loads(v)
    return v


class AttackerProfileResponse(PydanticBase):
    id: str
    ip_address: str
    first_seen: datetime
    last_seen: datetime
    total_events: int
    threat_score: float
    geo_country: str | None
    geo_city: str | None
    geo_asn: str | None
    ttps: list
    known_threat_intel: dict
    is_known_malicious: bool
    false_positive: bool
    notes: str | None
    model_config = {"from_attributes": True}

    @field_validator("ttps", mode="before")
    @classmethod
    def parse_ttps(cls, v):
        return _parse_json_field(v)

    @field_validator("known_threat_intel", mode="before")
    @classmethod
    def parse_threat_intel(cls, v):
        return _parse_json_field(v)


class AttackerSessionResponse(PydanticBase):
    id: str
    attacker_id: str
    honeypot_id: str
    event_ids: list
    started_at: datetime
    ended_at: datetime | None
    techniques_observed: list
    interaction_depth: str
    deception_awareness_score: float
    model_config = {"from_attributes": True}

    @field_validator("event_ids", mode="before")
    @classmethod
    def parse_event_ids(cls, v):
        return _parse_json_field(v)

    @field_validator("techniques_observed", mode="before")
    @classmethod
    def parse_techniques(cls, v):
        return _parse_json_field(v)


class AlertResponse(PydanticBase):
    id: str
    title: str
    severity: str
    status: str
    source_event_ids: list
    attacker_id: str | None
    incident_id: str | None
    enrichment_data: dict
    correlation_rule: str
    dedup_hash: str
    created_at: datetime
    updated_at: datetime
    acknowledged_by: str | None
    resolved_by: str | None
    suppressed_until: datetime | None
    model_config = {"from_attributes": True}

    @field_validator("source_event_ids", mode="before")
    @classmethod
    def parse_source_events(cls, v):
        return _parse_json_field(v)

    @field_validator("enrichment_data", mode="before")
    @classmethod
    def parse_enrichment(cls, v):
        return _parse_json_field(v)


class IncidentResponse(PydanticBase):
    id: str
    title: str
    severity: str
    status: str
    alert_ids: list
    attacker_ids: list
    escalation_level: str
    auto_escalated: bool
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None
    resolution_notes: str | None
    model_config = {"from_attributes": True}

    @field_validator("alert_ids", mode="before")
    @classmethod
    def parse_alert_ids(cls, v):
        return _parse_json_field(v)

    @field_validator("attacker_ids", mode="before")
    @classmethod
    def parse_attacker_ids(cls, v):
        return _parse_json_field(v)


class SIEMConnectorResponse(PydanticBase):
    id: str
    name: str
    connector_type: str
    config: dict
    enabled: bool
    health_status: str
    last_dispatch_at: datetime | None
    error_count: int
    model_config = {"from_attributes": True}

    @field_validator("config", mode="before")
    @classmethod
    def parse_config(cls, v):
        return _parse_json_field(v)


# --- Request Schemas ---

class AcknowledgeRequest(PydanticBase):
    analyst_id: str


class ResolveAlertRequest(PydanticBase):
    analyst_id: str
    notes: str = ""


class SuppressRequest(PydanticBase):
    duration_minutes: int


class ResolveIncidentRequest(PydanticBase):
    analyst_id: str
    resolution_notes: str


class EscalateIncidentRequest(PydanticBase):
    analyst_id: str
    new_severity: str

    @field_validator("new_severity")
    @classmethod
    def validate_severity(cls, v):
        if v not in {"low", "medium", "high", "critical"}:
            raise ValueError("severity must be one of: low, medium, high, critical")
        return v


class AttackerNoteRequest(PydanticBase):
    analyst_id: str
    note: str


class SIEMConnectorCreate(PydanticBase):
    name: str
    connector_type: str
    config: dict
    enabled: bool = True

    @field_validator("connector_type")
    @classmethod
    def validate_type(cls, v):
        valid = {"splunk_hec", "elastic", "syslog", "webhook"}
        if v not in valid:
            raise ValueError(f"connector_type must be one of {valid}")
        return v


class SIEMConnectorUpdate(PydanticBase):
    name: str | None = None
    config: dict | None = None
    enabled: bool | None = None
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_enrichment_models.py -v`
Expected: All 8 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/models/enrichment.py app/core/config.py tests/test_enrichment_models.py
git commit -m "feat: add enrichment data models and config settings"
```

---

### Task 2: Enrichment Providers

**Files:**
- Create: `backend/app/services/enrichment/__init__.py`
- Create: `backend/app/services/enrichment/pipeline.py`
- Create: `backend/app/services/enrichment/providers.py`
- Test: `backend/tests/test_enrichment_pipeline.py`

- [ ] **Step 1: Write failing tests for enrichment providers**

Create `backend/tests/test_enrichment_pipeline.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.services.enrichment.providers import (
    EnrichmentFragment,
    GeoIPProvider,
    HistoricalProvider,
    ThreatIntelProvider,
    TTPClassifier,
)
from app.services.enrichment.pipeline import EnrichmentPipeline, EnrichmentResult


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


# --- GeoIPProvider Tests ---

@pytest.mark.asyncio
async def test_geoip_provider_returns_fragment():
    provider = GeoIPProvider()
    event = {"source": "203.0.113.50", "event_type": "ssh_brute_force", "severity": "high", "payload": {}}
    result = await provider.enrich(event, None)
    assert isinstance(result, EnrichmentFragment)
    assert result.provider_name == "geoip"
    # Should have geo fields even if DB not present (graceful fallback)
    assert "country" in result.data or result.data == {}


# --- HistoricalProvider Tests ---

@pytest.mark.asyncio
async def test_historical_provider_no_prior_activity(db):
    provider = HistoricalProvider(db)
    event = {"source": "10.0.0.1", "event_type": "ssh_login", "severity": "medium", "payload": {}}
    result = await provider.enrich(event, None)
    assert result.provider_name == "historical"
    assert result.data["total_prior_events"] == 0
    assert result.data["prior_honeypots"] == []


@pytest.mark.asyncio
async def test_historical_provider_with_prior_activity(db):
    profile = AttackerProfileORM(
        id="p1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc) - timedelta(days=7),
        last_seen=datetime.now(timezone.utc) - timedelta(hours=1),
        total_events=15, threat_score=0.6,
        ttps=json.dumps([{"mitre_id": "T1110.001"}]),
        known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    session_orm = AttackerSessionORM(
        id="s1", attacker_id="p1", honeypot_id="cowrie-ssh-1",
        event_ids=json.dumps(["e1", "e2"]),
        started_at=datetime.now(timezone.utc) - timedelta(hours=2),
        techniques_observed=json.dumps([]), interaction_depth="deep",
        deception_awareness_score=0.2,
    )
    db.add(session_orm)
    await db.commit()

    provider = HistoricalProvider(db)
    result = await provider.enrich({"source": "10.0.0.1", "event_type": "ssh_login", "severity": "medium", "payload": {}}, profile)
    assert result.data["total_prior_events"] == 15
    assert "cowrie-ssh-1" in result.data["prior_honeypots"]
    assert result.data["known_ttps"] == [{"mitre_id": "T1110.001"}]


# --- TTPClassifier Tests ---

@pytest.mark.asyncio
async def test_ttp_classifier_ssh_brute_force():
    classifier = TTPClassifier()
    event = {"source": "10.0.0.1", "event_type": "ssh_brute_force", "severity": "high", "payload": {"attempts": 100}}
    result = await classifier.enrich(event, None)
    assert result.provider_name == "ttp_classifier"
    techniques = result.data["techniques"]
    mitre_ids = [t["mitre_id"] for t in techniques]
    assert "T1110" in mitre_ids


@pytest.mark.asyncio
async def test_ttp_classifier_port_scan():
    classifier = TTPClassifier()
    event = {"source": "10.0.0.1", "event_type": "port_scan", "severity": "low", "payload": {"ports_scanned": 500}}
    result = await classifier.enrich(event, None)
    techniques = result.data["techniques"]
    mitre_ids = [t["mitre_id"] for t in techniques]
    assert "T1046" in mitre_ids


@pytest.mark.asyncio
async def test_ttp_classifier_lateral_movement():
    classifier = TTPClassifier()
    event = {"source": "10.0.0.1", "event_type": "lateral_movement", "severity": "critical", "payload": {}}
    result = await classifier.enrich(event, None)
    techniques = result.data["techniques"]
    mitre_ids = [t["mitre_id"] for t in techniques]
    assert "T1021" in mitre_ids


@pytest.mark.asyncio
async def test_ttp_classifier_deep_interaction_adds_deception_technique():
    classifier = TTPClassifier()
    event = {"source": "10.0.0.1", "event_type": "honeypot_interaction", "severity": "medium", "payload": {"interaction_depth": "deep", "session_duration": 600}}
    result = await classifier.enrich(event, None)
    techniques = result.data["techniques"]
    custom_ids = [t.get("custom_id") for t in techniques]
    assert "deception:interaction-depth" in custom_ids


# --- ThreatIntelProvider Tests ---

@pytest.mark.asyncio
async def test_threat_intel_provider_cached_result(db):
    profile = AttackerProfileORM(
        id="p1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.0,
        ttps=json.dumps([]),
        known_threat_intel=json.dumps({"abuseipdb": {"score": 90, "cached_at": datetime.now(timezone.utc).isoformat()}}),
        is_known_malicious=True, false_positive=False,
    )
    provider = ThreatIntelProvider()
    result = await provider.enrich({"source": "10.0.0.1", "event_type": "test", "severity": "low", "payload": {}}, profile)
    assert result.provider_name == "threat_intel"
    assert result.data["cached"] is True
    assert result.data["is_known_malicious"] is True


@pytest.mark.asyncio
async def test_threat_intel_provider_no_profile_returns_empty():
    provider = ThreatIntelProvider()
    result = await provider.enrich({"source": "10.0.0.1", "event_type": "test", "severity": "low", "payload": {}}, None)
    assert result.provider_name == "threat_intel"
    assert result.data["cached"] is False


# --- EnrichmentPipeline Tests ---

@pytest.mark.asyncio
async def test_pipeline_creates_attacker_profile(db):
    pipeline = EnrichmentPipeline(db)
    event = {"source": "10.99.0.1", "event_type": "ssh_brute_force", "severity": "high", "payload": {"honeypot_id": "hp-1"}}
    result = await pipeline.enrich(event)
    assert isinstance(result, EnrichmentResult)
    assert result.attacker_ip == "10.99.0.1"
    assert result.event == event
    # Profile should now exist in DB
    q = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "10.99.0.1"))
    profile = q.scalar_one()
    assert profile.total_events == 1


@pytest.mark.asyncio
async def test_pipeline_updates_existing_profile(db):
    profile = AttackerProfileORM(
        id="p1", ip_address="10.99.0.2",
        first_seen=datetime.now(timezone.utc) - timedelta(days=1),
        last_seen=datetime.now(timezone.utc) - timedelta(hours=1),
        total_events=5, threat_score=0.3,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    await db.commit()

    pipeline = EnrichmentPipeline(db)
    event = {"source": "10.99.0.2", "event_type": "port_scan", "severity": "low", "payload": {"honeypot_id": "hp-2"}}
    result = await pipeline.enrich(event)

    q = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "10.99.0.2"))
    updated = q.scalar_one()
    assert updated.total_events == 6


@pytest.mark.asyncio
async def test_pipeline_creates_session(db):
    pipeline = EnrichmentPipeline(db)
    event = {"source": "10.99.0.3", "event_type": "honeypot_interaction", "severity": "medium", "payload": {"honeypot_id": "hp-3", "interaction_depth": "shallow"}}
    result = await pipeline.enrich(event)
    q = await db.execute(select(AttackerSessionORM).where(AttackerSessionORM.attacker_id == result.attacker_profile_id))
    sessions = list(q.scalars().all())
    assert len(sessions) == 1
    assert sessions[0].honeypot_id == "hp-3"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_enrichment_pipeline.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.enrichment'`

- [ ] **Step 3: Create enrichment providers**

Create `backend/app/services/enrichment/__init__.py`:

```python
from app.services.enrichment.pipeline import EnrichmentPipeline, EnrichmentResult

__all__ = ["EnrichmentPipeline", "EnrichmentResult"]
```

Create `backend/app/services/enrichment/providers.py`:

```python
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AttackerProfileORM, AttackerSessionORM

# MITRE ATT&CK mapping table
TTP_MAPPING = {
    "ssh_brute_force": [{"mitre_id": "T1110", "name": "Brute Force", "confidence": 0.9}],
    "ssh_login": [{"mitre_id": "T1078", "name": "Valid Accounts", "confidence": 0.7}],
    "port_scan": [{"mitre_id": "T1046", "name": "Network Service Discovery", "confidence": 0.9}],
    "lateral_movement": [{"mitre_id": "T1021", "name": "Remote Services", "confidence": 0.8}],
    "data_exfiltration": [{"mitre_id": "T1041", "name": "Exfiltration Over C2 Channel", "confidence": 0.8}],
    "malware_upload": [{"mitre_id": "T1105", "name": "Ingress Tool Transfer", "confidence": 0.9}],
    "credential_theft": [{"mitre_id": "T1003", "name": "OS Credential Dumping", "confidence": 0.8}],
    "smb_exploit": [{"mitre_id": "T1210", "name": "Exploitation of Remote Services", "confidence": 0.85}],
    "http_exploit": [{"mitre_id": "T1190", "name": "Exploit Public-Facing Application", "confidence": 0.85}],
    "honeypot_interaction": [{"mitre_id": "T1595", "name": "Active Scanning", "confidence": 0.6}],
}

DECEPTION_DEPTH_THRESHOLD = {
    "deep": {"custom_id": "deception:interaction-depth", "name": "Deep Honeypot Interaction", "confidence": 0.8},
    "persistent": {"custom_id": "deception:interaction-depth", "name": "Persistent Honeypot Interaction", "confidence": 0.95},
}


@dataclass
class EnrichmentFragment:
    provider_name: str
    data: dict = field(default_factory=dict)


class GeoIPProvider:
    name = "geoip"

    async def enrich(self, event: dict, profile: AttackerProfileORM | None) -> EnrichmentFragment:
        ip = event.get("source", "")
        # Lightweight heuristic-based geo assignment for IPs without external DB.
        # In production, load a GeoLite2 database here.
        geo = {}
        if ip:
            parts = ip.split(".")
            if len(parts) == 4:
                # Private ranges get no geo data (as expected)
                first_octet = int(parts[0])
                if first_octet == 10 or (first_octet == 172 and 16 <= int(parts[1]) <= 31) or (first_octet == 192 and int(parts[1]) == 168):
                    geo = {"country": None, "city": None, "asn": None, "is_private": True}
                else:
                    geo = {"country": "unknown", "city": "unknown", "asn": "unknown", "is_private": False}
        return EnrichmentFragment(provider_name=self.name, data=geo)


class HistoricalProvider:
    name = "historical"

    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def enrich(self, event: dict, profile: AttackerProfileORM | None) -> EnrichmentFragment:
        ip = event.get("source", "")
        data = {"total_prior_events": 0, "prior_honeypots": [], "known_ttps": [], "first_seen": None, "days_active": 0}

        if profile is None:
            result = await self.db.execute(
                select(AttackerProfileORM).where(AttackerProfileORM.ip_address == ip)
            )
            profile = result.scalar_one_or_none()

        if profile is None:
            return EnrichmentFragment(provider_name=self.name, data=data)

        data["total_prior_events"] = profile.total_events
        data["known_ttps"] = json.loads(profile.ttps)
        data["first_seen"] = profile.first_seen.isoformat()
        data["days_active"] = (datetime.now(timezone.utc) - profile.first_seen).days

        sessions_result = await self.db.execute(
            select(AttackerSessionORM).where(AttackerSessionORM.attacker_id == profile.id)
        )
        sessions = list(sessions_result.scalars().all())
        data["prior_honeypots"] = list({s.honeypot_id for s in sessions})

        return EnrichmentFragment(provider_name=self.name, data=data)


class ThreatIntelProvider:
    name = "threat_intel"

    async def enrich(self, event: dict, profile: AttackerProfileORM | None) -> EnrichmentFragment:
        # If profile has cached threat intel, use it (check TTL in production)
        if profile and profile.known_threat_intel:
            intel = json.loads(profile.known_threat_intel)
            if intel:
                return EnrichmentFragment(
                    provider_name=self.name,
                    data={"cached": True, "is_known_malicious": profile.is_known_malicious, "intel": intel},
                )
        # No cached data and no external feeds configured — return empty
        return EnrichmentFragment(
            provider_name=self.name,
            data={"cached": False, "is_known_malicious": False, "intel": {}},
        )


class TTPClassifier:
    name = "ttp_classifier"

    async def enrich(self, event: dict, profile: AttackerProfileORM | None) -> EnrichmentFragment:
        event_type = event.get("event_type", "")
        payload = event.get("payload", {})
        techniques = []

        # Map event type to MITRE ATT&CK techniques
        mapped = TTP_MAPPING.get(event_type, [])
        techniques.extend(mapped)

        # Custom deception-specific techniques
        depth = payload.get("interaction_depth", "")
        if depth in DECEPTION_DEPTH_THRESHOLD:
            techniques.append(DECEPTION_DEPTH_THRESHOLD[depth])

        # Deception awareness indicator
        session_duration = payload.get("session_duration", 0)
        if session_duration > 300 and depth in ("deep", "persistent"):
            techniques.append({
                "custom_id": "deception:awareness-indicator",
                "name": "Possible Deception Awareness",
                "confidence": min(0.5 + (session_duration / 3600), 1.0),
            })

        return EnrichmentFragment(provider_name=self.name, data={"techniques": techniques})
```

- [ ] **Step 4: Create enrichment pipeline**

Create `backend/app/services/enrichment/pipeline.py`:

```python
import asyncio
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.services.enrichment.providers import (
    EnrichmentFragment,
    GeoIPProvider,
    HistoricalProvider,
    ThreatIntelProvider,
    TTPClassifier,
)


@dataclass
class EnrichmentResult:
    attacker_ip: str
    attacker_profile_id: str
    event: dict
    fragments: dict[str, EnrichmentFragment] = field(default_factory=dict)
    threat_score: float = 0.0
    techniques: list[dict] = field(default_factory=list)

    @property
    def severity_override(self) -> str | None:
        if self.threat_score >= 0.8:
            return "critical"
        if self.threat_score >= 0.6:
            return "high"
        return None

    def to_dict(self) -> dict:
        return {
            "attacker_ip": self.attacker_ip,
            "attacker_profile_id": self.attacker_profile_id,
            "threat_score": self.threat_score,
            "techniques": self.techniques,
            "fragments": {k: v.data for k, v in self.fragments.items()},
        }


class EnrichmentPipeline:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session
        self.providers = [
            GeoIPProvider(),
            HistoricalProvider(db_session),
            ThreatIntelProvider(),
            TTPClassifier(),
        ]

    async def _get_or_create_profile(self, ip: str) -> AttackerProfileORM:
        result = await self.db.execute(
            select(AttackerProfileORM).where(AttackerProfileORM.ip_address == ip)
        )
        profile = result.scalar_one_or_none()
        if profile is None:
            now = datetime.now(timezone.utc)
            profile = AttackerProfileORM(
                id=str(uuid.uuid4()), ip_address=ip,
                first_seen=now, last_seen=now,
                total_events=0, threat_score=0.0,
                ttps=json.dumps([]), known_threat_intel=json.dumps({}),
                is_known_malicious=False, false_positive=False,
            )
            self.db.add(profile)
            await self.db.flush()
        return profile

    def _compute_threat_score(self, fragments: dict[str, EnrichmentFragment], profile: AttackerProfileORM) -> float:
        score = 0.0
        # Threat intel contribution
        ti = fragments.get("threat_intel", EnrichmentFragment("threat_intel"))
        if ti.data.get("is_known_malicious"):
            score += 0.4
        # Historical activity contribution
        hist = fragments.get("historical", EnrichmentFragment("historical"))
        prior_events = hist.data.get("total_prior_events", 0)
        if prior_events > 50:
            score += 0.2
        elif prior_events > 10:
            score += 0.1
        # TTP sophistication contribution
        ttp = fragments.get("ttp_classifier", EnrichmentFragment("ttp_classifier"))
        techniques = ttp.data.get("techniques", [])
        has_custom = any("custom_id" in t for t in techniques)
        if has_custom:
            score += 0.2
        if len(techniques) >= 3:
            score += 0.1
        elif len(techniques) >= 1:
            score += 0.05
        # Prior honeypot spread
        prior_honeypots = hist.data.get("prior_honeypots", [])
        if len(prior_honeypots) >= 3:
            score += 0.15
        elif len(prior_honeypots) >= 1:
            score += 0.05
        return min(score, 1.0)

    async def _upsert_session(self, profile: AttackerProfileORM, event: dict, techniques: list[dict]) -> None:
        honeypot_id = event.get("payload", {}).get("honeypot_id", event.get("source", "unknown"))
        depth = event.get("payload", {}).get("interaction_depth", "probe")
        awareness = 0.0
        for t in techniques:
            if t.get("custom_id") == "deception:awareness-indicator":
                awareness = t.get("confidence", 0.0)
                break
        session = AttackerSessionORM(
            id=str(uuid.uuid4()), attacker_id=profile.id, honeypot_id=honeypot_id,
            event_ids=json.dumps([event.get("id", str(uuid.uuid4()))]),
            started_at=datetime.now(timezone.utc),
            techniques_observed=json.dumps(techniques),
            interaction_depth=depth, deception_awareness_score=awareness,
        )
        self.db.add(session)

    async def enrich(self, event: dict) -> EnrichmentResult:
        ip = event.get("source", "")
        profile = await self._get_or_create_profile(ip)

        # Run all providers concurrently
        tasks = [provider.enrich(event, profile) for provider in self.providers]
        fragment_list = await asyncio.gather(*tasks)
        fragments = {f.provider_name: f for f in fragment_list}

        # Compute threat score
        threat_score = self._compute_threat_score(fragments, profile)

        # Extract techniques
        ttp_fragment = fragments.get("ttp_classifier", EnrichmentFragment("ttp_classifier"))
        techniques = ttp_fragment.data.get("techniques", [])

        # Update profile
        profile.total_events += 1
        profile.last_seen = datetime.now(timezone.utc)
        profile.threat_score = threat_score

        # Update geo from GeoIP
        geo = fragments.get("geoip", EnrichmentFragment("geoip"))
        if geo.data.get("country") and geo.data["country"] != "unknown":
            profile.geo_country = geo.data["country"]
            profile.geo_city = geo.data.get("city")
            profile.geo_asn = geo.data.get("asn")

        # Merge TTPs
        existing_ttps = json.loads(profile.ttps)
        existing_mitre_ids = {t.get("mitre_id") or t.get("custom_id") for t in existing_ttps}
        for tech in techniques:
            tech_id = tech.get("mitre_id") or tech.get("custom_id")
            if tech_id and tech_id not in existing_mitre_ids:
                existing_ttps.append(tech)
                existing_mitre_ids.add(tech_id)
        profile.ttps = json.dumps(existing_ttps)

        # Update threat intel from provider
        ti = fragments.get("threat_intel", EnrichmentFragment("threat_intel"))
        if ti.data.get("is_known_malicious"):
            profile.is_known_malicious = True

        await self._upsert_session(profile, event, techniques)
        await self.db.commit()

        return EnrichmentResult(
            attacker_ip=ip,
            attacker_profile_id=profile.id,
            event=event,
            fragments=fragments,
            threat_score=threat_score,
            techniques=techniques,
        )
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_enrichment_pipeline.py -v`
Expected: All 12 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/services/enrichment/ tests/test_enrichment_pipeline.py
git commit -m "feat: add enrichment pipeline with GeoIP, historical, threat intel, and TTP providers"
```

---

### Task 3: Correlation Engine

**Files:**
- Create: `backend/app/services/correlation/__init__.py`
- Create: `backend/app/services/correlation/engine.py`
- Create: `backend/app/services/correlation/rules.py`
- Test: `backend/tests/test_correlation.py`

- [ ] **Step 1: Write failing tests for correlation rules and engine**

Create `backend/tests/test_correlation.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AlertORM, AttackerProfileORM, AttackerSessionORM
from app.services.correlation.engine import CorrelationEngine, CorrelationMatch
from app.services.correlation.rules import (
    DeceptionAwareRule,
    KnownThreatActorRule,
    LateralMovementRule,
    MultiHoneypotRule,
    RapidEscalationRule,
)
from app.services.enrichment.pipeline import EnrichmentResult
from app.services.enrichment.providers import EnrichmentFragment


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _make_enrichment_result(ip="10.0.0.1", profile_id="p1", event_type="ssh_brute_force",
                            threat_score=0.3, techniques=None, fragments=None, event=None):
    if techniques is None:
        techniques = [{"mitre_id": "T1110", "confidence": 0.9}]
    if fragments is None:
        fragments = {
            "historical": EnrichmentFragment("historical", {"total_prior_events": 5, "prior_honeypots": ["hp-1"], "known_ttps": []}),
            "threat_intel": EnrichmentFragment("threat_intel", {"cached": False, "is_known_malicious": False, "intel": {}}),
            "ttp_classifier": EnrichmentFragment("ttp_classifier", {"techniques": techniques}),
            "geoip": EnrichmentFragment("geoip", {"country": "US"}),
        }
    if event is None:
        event = {"source": ip, "event_type": event_type, "severity": "high", "payload": {}}
    return EnrichmentResult(
        attacker_ip=ip, attacker_profile_id=profile_id,
        event=event, fragments=fragments,
        threat_score=threat_score, techniques=techniques,
    )


# --- MultiHoneypotRule ---

@pytest.mark.asyncio
async def test_multi_honeypot_rule_triggers(db):
    # Create prior sessions across 2 honeypots
    for i, hp in enumerate(["hp-1", "hp-2"]):
        db.add(AttackerSessionORM(
            id=f"s{i}", attacker_id="p1", honeypot_id=hp,
            event_ids=json.dumps([f"e{i}"]),
            started_at=datetime.now(timezone.utc) - timedelta(minutes=30),
            techniques_observed=json.dumps([]), interaction_depth="probe",
            deception_awareness_score=0.0,
        ))
    await db.commit()

    rule = MultiHoneypotRule(db)
    enriched = _make_enrichment_result()
    match = await rule.matches(enriched, [])
    assert match is not None
    assert match.rule_name == "MultiHoneypotRule"
    assert match.severity_override == "high"


@pytest.mark.asyncio
async def test_multi_honeypot_rule_no_trigger_single_hp(db):
    db.add(AttackerSessionORM(
        id="s1", attacker_id="p1", honeypot_id="hp-1",
        event_ids=json.dumps(["e1"]),
        started_at=datetime.now(timezone.utc) - timedelta(minutes=30),
        techniques_observed=json.dumps([]), interaction_depth="probe",
        deception_awareness_score=0.0,
    ))
    await db.commit()

    rule = MultiHoneypotRule(db)
    enriched = _make_enrichment_result()
    match = await rule.matches(enriched, [])
    assert match is None


# --- KnownThreatActorRule ---

@pytest.mark.asyncio
async def test_known_threat_actor_rule_triggers():
    fragments = {
        "threat_intel": EnrichmentFragment("threat_intel", {"cached": True, "is_known_malicious": True, "intel": {"abuseipdb": {"score": 90}}}),
        "historical": EnrichmentFragment("historical", {"total_prior_events": 0, "prior_honeypots": []}),
        "ttp_classifier": EnrichmentFragment("ttp_classifier", {"techniques": []}),
        "geoip": EnrichmentFragment("geoip", {}),
    }
    enriched = _make_enrichment_result(fragments=fragments, threat_score=0.5)
    rule = KnownThreatActorRule()
    match = await rule.matches(enriched, [])
    assert match is not None
    assert match.severity_override == "high"


@pytest.mark.asyncio
async def test_known_threat_actor_rule_no_trigger():
    enriched = _make_enrichment_result()
    rule = KnownThreatActorRule()
    match = await rule.matches(enriched, [])
    assert match is None


# --- RapidEscalationRule ---

@pytest.mark.asyncio
async def test_rapid_escalation_rule_triggers(db):
    now = datetime.now(timezone.utc)
    # Probe 10 minutes ago, then deep now
    db.add(AttackerSessionORM(
        id="s1", attacker_id="p1", honeypot_id="hp-1",
        event_ids=json.dumps(["e1"]),
        started_at=now - timedelta(minutes=10),
        techniques_observed=json.dumps([]), interaction_depth="probe",
        deception_awareness_score=0.0,
    ))
    db.add(AttackerSessionORM(
        id="s2", attacker_id="p1", honeypot_id="hp-1",
        event_ids=json.dumps(["e2"]),
        started_at=now - timedelta(minutes=1),
        techniques_observed=json.dumps([]), interaction_depth="deep",
        deception_awareness_score=0.0,
    ))
    await db.commit()

    rule = RapidEscalationRule(db)
    enriched = _make_enrichment_result()
    match = await rule.matches(enriched, [])
    assert match is not None
    assert match.severity_override == "high"


# --- LateralMovementRule ---

@pytest.mark.asyncio
async def test_lateral_movement_rule_triggers():
    event = {"source": "10.0.0.1", "event_type": "lateral_movement", "severity": "critical", "payload": {"segments": ["seg-1", "seg-2"]}}
    enriched = _make_enrichment_result(event=event)
    rule = LateralMovementRule()
    match = await rule.matches(enriched, [])
    assert match is not None
    assert match.severity_override == "critical"


@pytest.mark.asyncio
async def test_lateral_movement_rule_no_trigger():
    enriched = _make_enrichment_result()
    rule = LateralMovementRule()
    match = await rule.matches(enriched, [])
    assert match is None


# --- DeceptionAwareRule ---

@pytest.mark.asyncio
async def test_deception_aware_rule_triggers():
    techniques = [{"custom_id": "deception:awareness-indicator", "confidence": 0.8}]
    enriched = _make_enrichment_result(techniques=techniques, threat_score=0.5)
    rule = DeceptionAwareRule()
    match = await rule.matches(enriched, [])
    assert match is not None


@pytest.mark.asyncio
async def test_deception_aware_rule_no_trigger():
    enriched = _make_enrichment_result(threat_score=0.3)
    rule = DeceptionAwareRule()
    match = await rule.matches(enriched, [])
    assert match is None


# --- CorrelationEngine ---

@pytest.mark.asyncio
async def test_correlation_engine_returns_default_when_no_rules_match(db):
    engine = CorrelationEngine(db)
    enriched = _make_enrichment_result()
    result = await engine.evaluate(enriched)
    assert result is not None
    assert result.rule_name == "default"
    assert result.severity_override is None


@pytest.mark.asyncio
async def test_correlation_engine_returns_highest_severity_match(db):
    # Create multi-honeypot scenario
    for i, hp in enumerate(["hp-1", "hp-2"]):
        db.add(AttackerSessionORM(
            id=f"s{i}", attacker_id="p1", honeypot_id=hp,
            event_ids=json.dumps([f"e{i}"]),
            started_at=datetime.now(timezone.utc) - timedelta(minutes=30),
            techniques_observed=json.dumps([]), interaction_depth="probe",
            deception_awareness_score=0.0,
        ))
    await db.commit()

    # Also make it a known threat actor
    fragments = {
        "threat_intel": EnrichmentFragment("threat_intel", {"cached": True, "is_known_malicious": True, "intel": {}}),
        "historical": EnrichmentFragment("historical", {"total_prior_events": 5, "prior_honeypots": ["hp-1", "hp-2"]}),
        "ttp_classifier": EnrichmentFragment("ttp_classifier", {"techniques": [{"mitre_id": "T1110"}]}),
        "geoip": EnrichmentFragment("geoip", {}),
    }
    enriched = _make_enrichment_result(fragments=fragments, threat_score=0.6)
    engine = CorrelationEngine(db)
    result = await engine.evaluate(enriched)
    assert result is not None
    assert result.rule_name != "default"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_correlation.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.correlation'`

- [ ] **Step 3: Create correlation rules**

Create `backend/app/services/correlation/__init__.py`:

```python
from app.services.correlation.engine import CorrelationEngine, CorrelationMatch

__all__ = ["CorrelationEngine", "CorrelationMatch"]
```

Create `backend/app/services/correlation/rules.py`:

```python
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AlertORM, AttackerSessionORM
from app.services.enrichment.pipeline import EnrichmentResult


@dataclass
class CorrelationMatch:
    rule_name: str
    matched_event_ids: list[str]
    severity_override: str | None
    incident_grouping_key: str


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class MultiHoneypotRule:
    """Same attacker hits 2+ honeypots within 1 hour."""
    name = "MultiHoneypotRule"

    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def matches(self, enriched: EnrichmentResult, recent_alerts: list[AlertORM]) -> CorrelationMatch | None:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        result = await self.db.execute(
            select(AttackerSessionORM).where(
                AttackerSessionORM.attacker_id == enriched.attacker_profile_id,
                AttackerSessionORM.started_at >= cutoff,
            )
        )
        sessions = list(result.scalars().all())
        honeypots = {s.honeypot_id for s in sessions}
        if len(honeypots) >= 2:
            event_ids = []
            for s in sessions:
                event_ids.extend(json.loads(s.event_ids))
            return CorrelationMatch(
                rule_name=self.name,
                matched_event_ids=event_ids,
                severity_override="high",
                incident_grouping_key=enriched.attacker_profile_id,
            )
        return None


class RapidEscalationRule:
    """Attacker progresses from probe to deep interaction within 15 minutes."""
    name = "RapidEscalationRule"

    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def matches(self, enriched: EnrichmentResult, recent_alerts: list[AlertORM]) -> CorrelationMatch | None:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)
        result = await self.db.execute(
            select(AttackerSessionORM).where(
                AttackerSessionORM.attacker_id == enriched.attacker_profile_id,
                AttackerSessionORM.started_at >= cutoff,
            ).order_by(AttackerSessionORM.started_at.asc())
        )
        sessions = list(result.scalars().all())
        depths_seen = [s.interaction_depth for s in sessions]
        has_probe = "probe" in depths_seen or "shallow" in depths_seen
        has_deep = "deep" in depths_seen or "persistent" in depths_seen
        if has_probe and has_deep:
            event_ids = []
            for s in sessions:
                event_ids.extend(json.loads(s.event_ids))
            return CorrelationMatch(
                rule_name=self.name,
                matched_event_ids=event_ids,
                severity_override="high",
                incident_grouping_key=enriched.attacker_profile_id,
            )
        return None


class KnownThreatActorRule:
    """Threat intel flags IP as known malicious."""
    name = "KnownThreatActorRule"

    async def matches(self, enriched: EnrichmentResult, recent_alerts: list[AlertORM]) -> CorrelationMatch | None:
        ti = enriched.fragments.get("threat_intel")
        if ti and ti.data.get("is_known_malicious"):
            return CorrelationMatch(
                rule_name=self.name,
                matched_event_ids=[],
                severity_override="high",
                incident_grouping_key=enriched.attacker_profile_id,
            )
        return None


class LateralMovementRule:
    """Activity across multiple network segments."""
    name = "LateralMovementRule"

    async def matches(self, enriched: EnrichmentResult, recent_alerts: list[AlertORM]) -> CorrelationMatch | None:
        event = enriched.event
        if event.get("event_type") == "lateral_movement":
            segments = event.get("payload", {}).get("segments", [])
            if len(segments) >= 2:
                return CorrelationMatch(
                    rule_name=self.name,
                    matched_event_ids=[],
                    severity_override="critical",
                    incident_grouping_key=enriched.attacker_profile_id,
                )
        return None


class DeceptionAwareRule:
    """High deception awareness score suggests sophisticated attacker."""
    name = "DeceptionAwareRule"

    async def matches(self, enriched: EnrichmentResult, recent_alerts: list[AlertORM]) -> CorrelationMatch | None:
        for t in enriched.techniques:
            if t.get("custom_id") == "deception:awareness-indicator" and t.get("confidence", 0) >= 0.7:
                return CorrelationMatch(
                    rule_name=self.name,
                    matched_event_ids=[],
                    severity_override="high",
                    incident_grouping_key=enriched.attacker_profile_id,
                )
        return None
```

- [ ] **Step 4: Create correlation engine**

Create `backend/app/services/correlation/engine.py`:

```python
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enrichment import AlertORM
from app.services.correlation.rules import (
    CorrelationMatch,
    DeceptionAwareRule,
    KnownThreatActorRule,
    LateralMovementRule,
    MultiHoneypotRule,
    RapidEscalationRule,
    SEVERITY_RANK,
)
from app.services.enrichment.pipeline import EnrichmentResult


class CorrelationEngine:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session
        self.rules = [
            MultiHoneypotRule(db_session),
            RapidEscalationRule(db_session),
            KnownThreatActorRule(),
            LateralMovementRule(),
            DeceptionAwareRule(),
        ]

    async def evaluate(self, enriched: EnrichmentResult) -> CorrelationMatch:
        # Get recent open alerts for context
        result = await self.db.execute(
            select(AlertORM).where(AlertORM.status.in_(["open", "acknowledged", "investigating"])).limit(100)
        )
        recent_alerts = list(result.scalars().all())

        matches = []
        for rule in self.rules:
            match = await rule.matches(enriched, recent_alerts)
            if match:
                matches.append(match)

        if not matches:
            return CorrelationMatch(
                rule_name="default",
                matched_event_ids=[],
                severity_override=None,
                incident_grouping_key=enriched.attacker_profile_id,
            )

        # Return highest severity match
        matches.sort(key=lambda m: SEVERITY_RANK.get(m.severity_override or "low", 0), reverse=True)
        return matches[0]
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_correlation.py -v`
Expected: All 12 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/services/correlation/ tests/test_correlation.py
git commit -m "feat: add correlation engine with 5 built-in rules"
```

---

### Task 4: Alert Manager

**Files:**
- Create: `backend/app/services/alert_manager.py`
- Test: `backend/tests/test_alert_manager.py`

- [ ] **Step 1: Write failing tests for alert manager**

Create `backend/tests/test_alert_manager.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AlertORM, AttackerProfileORM, IncidentORM
from app.services.alert_manager import AlertManager
from app.services.correlation.rules import CorrelationMatch
from app.services.enrichment.pipeline import EnrichmentResult
from app.services.enrichment.providers import EnrichmentFragment


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _make_enrichment(ip="10.0.0.1", profile_id="p1", event_type="ssh_brute_force", severity="high"):
    event = {"source": ip, "event_type": event_type, "severity": severity, "payload": {}, "id": str(uuid.uuid4())}
    return EnrichmentResult(
        attacker_ip=ip, attacker_profile_id=profile_id,
        event=event, fragments={
            "geoip": EnrichmentFragment("geoip", {"country": "US"}),
            "historical": EnrichmentFragment("historical", {"total_prior_events": 5}),
            "threat_intel": EnrichmentFragment("threat_intel", {"cached": False, "is_known_malicious": False}),
            "ttp_classifier": EnrichmentFragment("ttp_classifier", {"techniques": [{"mitre_id": "T1110"}]}),
        },
        threat_score=0.4, techniques=[{"mitre_id": "T1110"}],
    )


def _make_correlation(rule_name="KnownThreatActorRule", severity="high", grouping_key="p1"):
    return CorrelationMatch(
        rule_name=rule_name, matched_event_ids=["e1"],
        severity_override=severity, incident_grouping_key=grouping_key,
    )


@pytest.mark.asyncio
async def test_alert_manager_creates_alert(db):
    mgr = AlertManager(db)
    enriched = _make_enrichment()
    correlation = _make_correlation()
    alert = await mgr.process(enriched, correlation)
    assert alert is not None
    assert alert.severity == "high"
    assert alert.status == "open"
    assert alert.correlation_rule == "KnownThreatActorRule"


@pytest.mark.asyncio
async def test_alert_manager_deduplicates(db):
    mgr = AlertManager(db)
    enriched = _make_enrichment()
    correlation = _make_correlation()
    alert1 = await mgr.process(enriched, correlation)
    # Same attacker, same rule, same time bucket — should dedup
    alert2 = await mgr.process(enriched, correlation)
    assert alert1.id == alert2.id
    # Event IDs should be merged
    event_ids = json.loads(alert2.source_event_ids)
    assert len(event_ids) == 2


@pytest.mark.asyncio
async def test_alert_manager_creates_incident(db):
    mgr = AlertManager(db)
    enriched = _make_enrichment()
    correlation = _make_correlation()
    alert = await mgr.process(enriched, correlation)
    # Alert should have an incident
    assert alert.incident_id is not None
    result = await db.execute(select(IncidentORM).where(IncidentORM.id == alert.incident_id))
    incident = result.scalar_one()
    assert incident.status == "open"
    assert "p1" in json.loads(incident.attacker_ids)


@pytest.mark.asyncio
async def test_alert_manager_groups_into_existing_incident(db):
    mgr = AlertManager(db)
    enriched1 = _make_enrichment()
    correlation1 = _make_correlation(rule_name="Rule1", grouping_key="p1")
    alert1 = await mgr.process(enriched1, correlation1)

    # Different rule but same attacker — should group into same incident
    enriched2 = _make_enrichment()
    correlation2 = _make_correlation(rule_name="Rule2", grouping_key="p1")
    alert2 = await mgr.process(enriched2, correlation2)

    assert alert1.incident_id == alert2.incident_id


@pytest.mark.asyncio
async def test_alert_manager_respects_suppression(db):
    mgr = AlertManager(db)
    enriched = _make_enrichment()
    correlation = _make_correlation()
    alert = await mgr.process(enriched, correlation)

    # Suppress the alert
    alert.suppressed_until = datetime.now(timezone.utc) + timedelta(hours=1)
    await db.commit()

    # Same dedup hash — should return suppressed alert without adding events
    enriched2 = _make_enrichment()
    alert2 = await mgr.process(enriched2, correlation)
    assert alert2.id == alert.id
    # Events should NOT be added during suppression
    event_ids = json.loads(alert2.source_event_ids)
    assert len(event_ids) == 1


@pytest.mark.asyncio
async def test_alert_manager_auto_escalates_incident(db):
    mgr = AlertManager(db)
    # Create 3 high-severity alerts for the same attacker via different rules
    for i in range(3):
        enriched = _make_enrichment()
        correlation = _make_correlation(rule_name=f"Rule{i}", severity="high", grouping_key="p1")
        await mgr.process(enriched, correlation)

    result = await db.execute(select(IncidentORM))
    incident = result.scalar_one()
    alert_ids = json.loads(incident.alert_ids)
    assert len(alert_ids) == 3
    assert incident.severity == "critical"
    assert incident.auto_escalated is True


@pytest.mark.asyncio
async def test_alert_manager_default_correlation_uses_event_severity(db):
    mgr = AlertManager(db)
    enriched = _make_enrichment(severity="low")
    correlation = CorrelationMatch(
        rule_name="default", matched_event_ids=[],
        severity_override=None, incident_grouping_key="p1",
    )
    alert = await mgr.process(enriched, correlation)
    assert alert.severity == "low"


@pytest.mark.asyncio
async def test_mark_false_positive(db):
    db.add(AttackerProfileORM(
        id="p1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.5,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    ))
    await db.commit()

    mgr = AlertManager(db)
    enriched = _make_enrichment()
    correlation = _make_correlation()
    alert = await mgr.process(enriched, correlation)

    await mgr.mark_false_positive(alert.id, "analyst-1")

    result = await db.execute(select(AlertORM).where(AlertORM.id == alert.id))
    updated_alert = result.scalar_one()
    assert updated_alert.status == "false_positive"

    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.id == "p1"))
    profile = result.scalar_one()
    assert profile.false_positive is True
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_alert_manager.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.alert_manager'`

- [ ] **Step 3: Create alert manager**

Create `backend/app/services/alert_manager.py`:

```python
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.enrichment import AlertORM, AttackerProfileORM, IncidentORM
from app.services.correlation.rules import CorrelationMatch
from app.services.enrichment.pipeline import EnrichmentResult


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class AlertManager:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    def _compute_dedup_hash(self, attacker_ip: str, rule_name: str) -> str:
        window = settings.alert_dedup_window_seconds
        now = datetime.now(timezone.utc)
        time_bucket = int(now.timestamp()) // window
        content = f"{attacker_ip}:{rule_name}:{time_bucket}"
        return hashlib.sha256(content.encode()).hexdigest()

    async def _find_existing_alert(self, dedup_hash: str) -> AlertORM | None:
        result = await self.db.execute(
            select(AlertORM).where(
                AlertORM.dedup_hash == dedup_hash,
                AlertORM.status.in_(["open", "acknowledged", "investigating"]),
            )
        )
        return result.scalar_one_or_none()

    async def _get_or_create_incident(self, grouping_key: str, severity: str, alert_id: str) -> IncidentORM:
        result = await self.db.execute(
            select(IncidentORM).where(
                IncidentORM.status.in_(["open", "investigating"]),
            )
        )
        incidents = list(result.scalars().all())

        for incident in incidents:
            attacker_ids = json.loads(incident.attacker_ids)
            if grouping_key in attacker_ids:
                alert_ids = json.loads(incident.alert_ids)
                if alert_id not in alert_ids:
                    alert_ids.append(alert_id)
                    incident.alert_ids = json.dumps(alert_ids)
                    incident.updated_at = datetime.now(timezone.utc)
                    # Check auto-escalation
                    if len(alert_ids) >= settings.alert_auto_escalation_threshold and severity == "high":
                        incident.severity = "critical"
                        incident.escalation_level = "critical"
                        incident.auto_escalated = True
                return incident

        incident = IncidentORM(
            id=str(uuid.uuid4()),
            title=f"Incident for attacker {grouping_key}",
            severity=severity,
            status="open",
            alert_ids=json.dumps([alert_id]),
            attacker_ids=json.dumps([grouping_key]),
            escalation_level=severity,
            auto_escalated=False,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        self.db.add(incident)
        return incident

    async def process(self, enriched: EnrichmentResult, correlation: CorrelationMatch) -> AlertORM:
        dedup_hash = self._compute_dedup_hash(enriched.attacker_ip, correlation.rule_name)
        existing = await self._find_existing_alert(dedup_hash)
        severity = correlation.severity_override or enriched.event.get("severity", "medium")

        if existing:
            # Check suppression
            if existing.suppressed_until and existing.suppressed_until > datetime.now(timezone.utc):
                return existing
            # Aggregate: add event ID
            event_ids = json.loads(existing.source_event_ids)
            event_id = enriched.event.get("id", str(uuid.uuid4()))
            event_ids.append(event_id)
            existing.source_event_ids = json.dumps(event_ids)
            existing.updated_at = datetime.now(timezone.utc)
            # Bump severity if new event is more severe
            if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
                existing.severity = severity
            await self.db.commit()
            return existing

        event_id = enriched.event.get("id", str(uuid.uuid4()))
        alert = AlertORM(
            id=str(uuid.uuid4()),
            title=f"{enriched.event.get('event_type', 'unknown')} from {enriched.attacker_ip}",
            severity=severity,
            status="open",
            source_event_ids=json.dumps([event_id]),
            attacker_id=enriched.attacker_profile_id,
            enrichment_data=json.dumps(enriched.to_dict()),
            correlation_rule=correlation.rule_name,
            dedup_hash=dedup_hash,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        self.db.add(alert)
        await self.db.flush()

        incident = await self._get_or_create_incident(
            correlation.incident_grouping_key, severity, alert.id,
        )
        alert.incident_id = incident.id
        await self.db.commit()
        return alert

    async def mark_false_positive(self, alert_id: str, analyst_id: str) -> AlertORM:
        result = await self.db.execute(select(AlertORM).where(AlertORM.id == alert_id))
        alert = result.scalar_one()
        alert.status = "false_positive"
        alert.resolved_by = analyst_id
        alert.updated_at = datetime.now(timezone.utc)

        if alert.attacker_id:
            profile_result = await self.db.execute(
                select(AttackerProfileORM).where(AttackerProfileORM.id == alert.attacker_id)
            )
            profile = profile_result.scalar_one_or_none()
            if profile:
                profile.false_positive = True

        await self.db.commit()
        return alert
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_alert_manager.py -v`
Expected: All 8 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/alert_manager.py tests/test_alert_manager.py
git commit -m "feat: add alert manager with dedup, aggregation, incident grouping, and feedback loop"
```

---

### Task 5: SIEM Connector Framework

**Files:**
- Create: `backend/app/services/siem/__init__.py`
- Create: `backend/app/services/siem/connectors.py`
- Create: `backend/app/services/siem/dispatch_router.py`
- Test: `backend/tests/test_siem_connectors.py`

- [ ] **Step 1: Write failing tests for SIEM connectors and dispatch router**

Create `backend/tests/test_siem_connectors.py`:

```python
import json
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AlertORM, IncidentORM, SIEMConnectorConfigORM
from app.services.siem.connectors import (
    DispatchResult,
    ElasticConnector,
    SplunkHECConnector,
    SyslogConnector,
    WebhookConnector,
)
from app.services.siem.dispatch_router import DispatchRouter


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _make_alert():
    return AlertORM(
        id=str(uuid.uuid4()), title="Test alert", severity="high", status="open",
        source_event_ids=json.dumps(["e1"]), attacker_id="p1",
        enrichment_data=json.dumps({"threat_score": 0.7}),
        correlation_rule="TestRule", dedup_hash="hash1",
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )


def _make_incident():
    return IncidentORM(
        id=str(uuid.uuid4()), title="Test incident", severity="high", status="open",
        alert_ids=json.dumps(["a1"]), attacker_ids=json.dumps(["p1"]),
        escalation_level="high", auto_escalated=False,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )


# --- Serialization Tests ---

@pytest.mark.asyncio
async def test_splunk_hec_serializes():
    connector = SplunkHECConnector({"endpoint": "https://splunk:8088", "token": "abc", "sourcetype": "cdf"})
    alert = _make_alert()
    data = await connector.serialize(alert, None)
    parsed = json.loads(data)
    assert parsed["source"] == "cyber-deception-framework"
    assert parsed["sourcetype"] == "cdf"
    assert parsed["event"]["severity"] == "high"


@pytest.mark.asyncio
async def test_elastic_serializes():
    connector = ElasticConnector({"endpoint": "https://elastic:9200", "index": "cdf-alerts"})
    alert = _make_alert()
    data = await connector.serialize(alert, None)
    parsed = json.loads(data)
    assert parsed["event"]["kind"] == "alert"
    assert parsed["event"]["severity"] == "high"
    assert parsed["threat"]["framework"] == "cyber-deception-framework"


@pytest.mark.asyncio
async def test_syslog_serializes_cef():
    connector = SyslogConnector({"host": "syslog.local", "port": 514, "protocol": "udp"})
    alert = _make_alert()
    data = await connector.serialize(alert, None)
    cef = data.decode("utf-8")
    assert cef.startswith("CEF:0|CDF|CyberDeceptionFramework|1.0|")
    assert "high" in cef.lower() or "8" in cef


@pytest.mark.asyncio
async def test_webhook_serializes():
    connector = WebhookConnector({"url": "https://hooks.example.com/alert", "headers": {"X-Api-Key": "secret"}})
    alert = _make_alert()
    data = await connector.serialize(alert, None)
    parsed = json.loads(data)
    assert parsed["alert"]["severity"] == "high"
    assert parsed["source"] == "cyber-deception-framework"


# --- Dispatch Tests ---

@pytest.mark.asyncio
async def test_splunk_dispatch_success():
    connector = SplunkHECConnector({"endpoint": "https://splunk:8088", "token": "abc"})
    alert = _make_alert()
    payload = await connector.serialize(alert, None)
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = AsyncMock(status_code=200)
        result = await connector.dispatch(payload)
        assert result.success is True


@pytest.mark.asyncio
async def test_splunk_dispatch_failure():
    connector = SplunkHECConnector({"endpoint": "https://splunk:8088", "token": "abc"})
    alert = _make_alert()
    payload = await connector.serialize(alert, None)
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.side_effect = Exception("Connection refused")
        result = await connector.dispatch(payload)
        assert result.success is False
        assert "Connection refused" in result.error


# --- Health Check Tests ---

@pytest.mark.asyncio
async def test_webhook_health_check_healthy():
    connector = WebhookConnector({"url": "https://hooks.example.com/alert"})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = AsyncMock(status_code=200)
        status = await connector.health_check()
        assert status == "healthy"


@pytest.mark.asyncio
async def test_webhook_health_check_unhealthy():
    connector = WebhookConnector({"url": "https://hooks.example.com/alert"})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.side_effect = Exception("Timeout")
        status = await connector.health_check()
        assert status == "unhealthy"


# --- DispatchRouter Tests ---

@pytest.mark.asyncio
async def test_dispatch_router_sends_to_enabled_connectors(db):
    db.add(SIEMConnectorConfigORM(
        id="c1", name="Test Webhook", connector_type="webhook",
        config=json.dumps({"url": "https://hooks.example.com"}),
        enabled=True, health_status="healthy", error_count=0,
    ))
    db.add(SIEMConnectorConfigORM(
        id="c2", name="Disabled Connector", connector_type="webhook",
        config=json.dumps({"url": "https://disabled.example.com"}),
        enabled=False, health_status="healthy", error_count=0,
    ))
    await db.commit()

    router = DispatchRouter(db)
    alert = _make_alert()
    db.add(alert)
    await db.commit()

    with patch("app.services.siem.connectors.WebhookConnector.dispatch", new_callable=AsyncMock) as mock_dispatch:
        mock_dispatch.return_value = DispatchResult(success=True)
        results = await router.dispatch(alert, None)
        assert len(results) == 1
        assert results[0]["connector_name"] == "Test Webhook"
        assert results[0]["success"] is True


@pytest.mark.asyncio
async def test_dispatch_router_tracks_errors(db):
    db.add(SIEMConnectorConfigORM(
        id="c1", name="Flaky", connector_type="webhook",
        config=json.dumps({"url": "https://flaky.example.com"}),
        enabled=True, health_status="healthy", error_count=4,
    ))
    await db.commit()

    router = DispatchRouter(db)
    alert = _make_alert()
    db.add(alert)
    await db.commit()

    with patch("app.services.siem.connectors.WebhookConnector.dispatch", new_callable=AsyncMock) as mock_dispatch:
        mock_dispatch.return_value = DispatchResult(success=False, error="timeout")
        results = await router.dispatch(alert, None)

    result = await db.execute(select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == "c1"))
    connector = result.scalar_one()
    assert connector.error_count == 5
    assert connector.health_status == "unhealthy"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_siem_connectors.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.siem'`

- [ ] **Step 3: Create SIEM connectors**

Create `backend/app/services/siem/__init__.py`:

```python
from app.services.siem.dispatch_router import DispatchRouter

__all__ = ["DispatchRouter"]
```

Create `backend/app/services/siem/connectors.py`:

```python
import json
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from app.models.enrichment import AlertORM, IncidentORM


SEVERITY_TO_CEF = {"low": 3, "medium": 5, "high": 8, "critical": 10}


@dataclass
class DispatchResult:
    success: bool
    error: str = ""
    http_status: int | None = None


class SplunkHECConnector:
    connector_type = "splunk_hec"

    def __init__(self, config: dict):
        self.endpoint = config["endpoint"]
        self.token = config.get("token", "")
        self.sourcetype = config.get("sourcetype", "cyber_deception_framework")

    async def serialize(self, alert: AlertORM, incident: IncidentORM | None) -> bytes:
        enrichment = json.loads(alert.enrichment_data) if isinstance(alert.enrichment_data, str) else alert.enrichment_data
        event_data = {
            "alert_id": alert.id,
            "title": alert.title,
            "severity": alert.severity,
            "status": alert.status,
            "correlation_rule": alert.correlation_rule,
            "attacker_id": alert.attacker_id,
            "enrichment": enrichment,
            "source_event_ids": json.loads(alert.source_event_ids) if isinstance(alert.source_event_ids, str) else alert.source_event_ids,
        }
        if incident:
            event_data["incident_id"] = incident.id
            event_data["incident_severity"] = incident.severity
        payload = {
            "source": "cyber-deception-framework",
            "sourcetype": self.sourcetype,
            "time": int(datetime.now(timezone.utc).timestamp()),
            "event": event_data,
        }
        return json.dumps(payload).encode()

    async def dispatch(self, payload: bytes) -> DispatchResult:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.post(
                    f"{self.endpoint}/services/collector/event",
                    content=payload,
                    headers={"Authorization": f"Splunk {self.token}", "Content-Type": "application/json"},
                    timeout=10.0,
                )
                return DispatchResult(success=resp.status_code == 200, http_status=resp.status_code)
        except Exception as e:
            return DispatchResult(success=False, error=str(e))

    async def health_check(self) -> str:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{self.endpoint}/services/collector/health", timeout=5.0)
                return "healthy" if resp.status_code == 200 else "degraded"
        except Exception:
            return "unhealthy"


class ElasticConnector:
    connector_type = "elastic"

    def __init__(self, config: dict):
        self.endpoint = config["endpoint"]
        self.index = config.get("index", "cdf-alerts")
        self.api_key = config.get("api_key", "")

    async def serialize(self, alert: AlertORM, incident: IncidentORM | None) -> bytes:
        enrichment = json.loads(alert.enrichment_data) if isinstance(alert.enrichment_data, str) else alert.enrichment_data
        # Elastic Common Schema (ECS) format
        doc = {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "event": {
                "kind": "alert",
                "severity": alert.severity,
                "category": ["intrusion_detection"],
                "action": alert.correlation_rule,
            },
            "threat": {
                "framework": "cyber-deception-framework",
                "technique": enrichment.get("techniques", []),
            },
            "alert": {
                "id": alert.id,
                "title": alert.title,
                "status": alert.status,
            },
            "source": {"ip": enrichment.get("attacker_ip", "")},
        }
        if incident:
            doc["event"]["incident_id"] = incident.id
        return json.dumps(doc).encode()

    async def dispatch(self, payload: bytes) -> DispatchResult:
        try:
            async with httpx.AsyncClient() as client:
                headers = {"Content-Type": "application/json"}
                if self.api_key:
                    headers["Authorization"] = f"ApiKey {self.api_key}"
                resp = await client.post(
                    f"{self.endpoint}/{self.index}/_doc",
                    content=payload, headers=headers, timeout=10.0,
                )
                return DispatchResult(success=resp.status_code in (200, 201), http_status=resp.status_code)
        except Exception as e:
            return DispatchResult(success=False, error=str(e))

    async def health_check(self) -> str:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{self.endpoint}/_cluster/health", timeout=5.0)
                return "healthy" if resp.status_code == 200 else "degraded"
        except Exception:
            return "unhealthy"


class SyslogConnector:
    connector_type = "syslog"

    def __init__(self, config: dict):
        self.host = config["host"]
        self.port = config.get("port", 514)
        self.protocol = config.get("protocol", "udp")

    async def serialize(self, alert: AlertORM, incident: IncidentORM | None) -> bytes:
        cef_severity = SEVERITY_TO_CEF.get(alert.severity, 5)
        enrichment = json.loads(alert.enrichment_data) if isinstance(alert.enrichment_data, str) else alert.enrichment_data
        attacker_ip = enrichment.get("attacker_ip", "")
        # CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extensions
        cef = (
            f"CEF:0|CDF|CyberDeceptionFramework|1.0|{alert.correlation_rule}|{alert.title}|{cef_severity}|"
            f"src={attacker_ip} severity={alert.severity} alertId={alert.id}"
        )
        if incident:
            cef += f" incidentId={incident.id}"
        return cef.encode("utf-8")

    async def dispatch(self, payload: bytes) -> DispatchResult:
        import asyncio
        try:
            if self.protocol == "udp":
                loop = asyncio.get_event_loop()
                transport, _ = await loop.create_datagram_endpoint(
                    asyncio.DatagramProtocol, remote_addr=(self.host, self.port),
                )
                transport.sendto(payload)
                transport.close()
            else:
                reader, writer = await asyncio.open_connection(self.host, self.port)
                writer.write(payload + b"\n")
                await writer.drain()
                writer.close()
                await writer.wait_closed()
            return DispatchResult(success=True)
        except Exception as e:
            return DispatchResult(success=False, error=str(e))

    async def health_check(self) -> str:
        import asyncio
        try:
            if self.protocol == "tcp":
                reader, writer = await asyncio.open_connection(self.host, self.port)
                writer.close()
                await writer.wait_closed()
            return "healthy"
        except Exception:
            return "unhealthy"


class WebhookConnector:
    connector_type = "webhook"

    def __init__(self, config: dict):
        self.url = config["url"]
        self.headers = config.get("headers", {})

    async def serialize(self, alert: AlertORM, incident: IncidentORM | None) -> bytes:
        enrichment = json.loads(alert.enrichment_data) if isinstance(alert.enrichment_data, str) else alert.enrichment_data
        payload = {
            "source": "cyber-deception-framework",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert": {
                "id": alert.id,
                "title": alert.title,
                "severity": alert.severity,
                "status": alert.status,
                "correlation_rule": alert.correlation_rule,
                "enrichment": enrichment,
            },
        }
        if incident:
            payload["incident"] = {"id": incident.id, "severity": incident.severity}
        return json.dumps(payload).encode()

    async def dispatch(self, payload: bytes) -> DispatchResult:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.post(
                    self.url, content=payload,
                    headers={"Content-Type": "application/json", **self.headers},
                    timeout=10.0,
                )
                return DispatchResult(success=200 <= resp.status_code < 300, http_status=resp.status_code)
        except Exception as e:
            return DispatchResult(success=False, error=str(e))

    async def health_check(self) -> str:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(self.url, timeout=5.0)
                return "healthy" if 200 <= resp.status_code < 500 else "degraded"
        except Exception:
            return "unhealthy"


CONNECTOR_CLASSES = {
    "splunk_hec": SplunkHECConnector,
    "elastic": ElasticConnector,
    "syslog": SyslogConnector,
    "webhook": WebhookConnector,
}
```

- [ ] **Step 4: Create dispatch router**

Create `backend/app/services/siem/dispatch_router.py`:

```python
import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.enrichment import AlertORM, IncidentORM, SIEMConnectorConfigORM
from app.services.siem.connectors import CONNECTOR_CLASSES, DispatchResult


class DispatchRouter:
    def __init__(self, db_session: AsyncSession):
        self.db = db_session

    async def dispatch(self, alert: AlertORM, incident: IncidentORM | None) -> list[dict]:
        result = await self.db.execute(
            select(SIEMConnectorConfigORM).where(
                SIEMConnectorConfigORM.enabled == True,
                SIEMConnectorConfigORM.health_status != "unhealthy",
            )
        )
        configs = list(result.scalars().all())
        results = []

        for config_orm in configs:
            connector_cls = CONNECTOR_CLASSES.get(config_orm.connector_type)
            if not connector_cls:
                continue
            connector_config = json.loads(config_orm.config) if isinstance(config_orm.config, str) else config_orm.config
            connector = connector_cls(connector_config)

            try:
                payload = await connector.serialize(alert, incident)
                dispatch_result = await connector.dispatch(payload)
            except Exception as e:
                dispatch_result = DispatchResult(success=False, error=str(e))

            if dispatch_result.success:
                config_orm.error_count = 0
                config_orm.last_dispatch_at = datetime.now(timezone.utc)
                config_orm.health_status = "healthy"
            else:
                config_orm.error_count += 1
                if config_orm.error_count >= settings.siem_unhealthy_threshold:
                    config_orm.health_status = "unhealthy"

            results.append({
                "connector_name": config_orm.name,
                "connector_type": config_orm.connector_type,
                "success": dispatch_result.success,
                "error": dispatch_result.error,
            })

        await self.db.commit()
        return results
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_siem_connectors.py -v`
Expected: All 11 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/services/siem/ tests/test_siem_connectors.py
git commit -m "feat: add SIEM connector framework with Splunk, Elastic, Syslog, and Webhook connectors"
```

---

### Task 6: Alerts API Router

**Files:**
- Create: `backend/app/routers/alerts.py`
- Test: `backend/tests/test_alerts_api.py`

- [ ] **Step 1: Write failing tests for alerts API**

Create `backend/tests/test_alerts_api.py`:

```python
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import AlertORM, AttackerProfileORM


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


async def _seed_alert(db, alert_id="a1", severity="high", status="open"):
    alert = AlertORM(
        id=alert_id, title="SSH brute force from 10.0.0.1",
        severity=severity, status=status,
        source_event_ids=json.dumps(["e1"]),
        attacker_id="p1", incident_id="inc1",
        enrichment_data=json.dumps({"threat_score": 0.7}),
        correlation_rule="KnownThreatActorRule",
        dedup_hash="hash1",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(alert)
    await db.commit()
    return alert


@pytest.mark.asyncio
async def test_list_alerts(client, db):
    await _seed_alert(db, "a1", "high")
    await _seed_alert(db, "a2", "low")
    resp = await client.get("/api/alerts")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2


@pytest.mark.asyncio
async def test_list_alerts_filter_severity(client, db):
    await _seed_alert(db, "a1", "high")
    await _seed_alert(db, "a2", "low")
    resp = await client.get("/api/alerts?severity=high")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["severity"] == "high"


@pytest.mark.asyncio
async def test_get_alert(client, db):
    await _seed_alert(db, "a1")
    resp = await client.get("/api/alerts/a1")
    assert resp.status_code == 200
    assert resp.json()["id"] == "a1"


@pytest.mark.asyncio
async def test_get_alert_not_found(client):
    resp = await client.get("/api/alerts/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_acknowledge_alert(client, db):
    await _seed_alert(db, "a1")
    resp = await client.post("/api/alerts/a1/acknowledge", json={"analyst_id": "analyst-1"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "acknowledged"
    assert resp.json()["acknowledged_by"] == "analyst-1"


@pytest.mark.asyncio
async def test_resolve_alert(client, db):
    await _seed_alert(db, "a1")
    resp = await client.post("/api/alerts/a1/resolve", json={"analyst_id": "analyst-1", "notes": "benign"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "resolved"


@pytest.mark.asyncio
async def test_false_positive_alert(client, db):
    db.add(AttackerProfileORM(
        id="p1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=1, threat_score=0.5,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    ))
    await db.commit()
    await _seed_alert(db, "a1")
    resp = await client.post("/api/alerts/a1/false-positive", json={"analyst_id": "analyst-1"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "false_positive"


@pytest.mark.asyncio
async def test_suppress_alert(client, db):
    await _seed_alert(db, "a1")
    resp = await client.post("/api/alerts/a1/suppress", json={"duration_minutes": 60})
    assert resp.status_code == 200
    assert resp.json()["suppressed_until"] is not None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_alerts_api.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.routers.alerts'`

- [ ] **Step 3: Create alerts router**

Create `backend/app/routers/alerts.py`:

```python
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.enrichment import (
    AcknowledgeRequest,
    AlertORM,
    AlertResponse,
    AttackerProfileORM,
    ResolveAlertRequest,
    SuppressRequest,
)

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertResponse])
async def list_alerts(
    status: str | None = None,
    severity: str | None = None,
    attacker_id: str | None = None,
    incident_id: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(AlertORM).order_by(AlertORM.created_at.desc())
    if status:
        query = query.where(AlertORM.status == status)
    if severity:
        query = query.where(AlertORM.severity == severity)
    if attacker_id:
        query = query.where(AlertORM.attacker_id == attacker_id)
    if incident_id:
        query = query.where(AlertORM.incident_id == incident_id)
    result = await db.execute(query)
    return [AlertResponse.model_validate(a) for a in result.scalars().all()]


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(alert_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/acknowledge", response_model=AlertResponse)
async def acknowledge_alert(alert_id: str, req: AcknowledgeRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "acknowledged"
    alert.acknowledged_by = req.analyst_id
    alert.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/resolve", response_model=AlertResponse)
async def resolve_alert(alert_id: str, req: ResolveAlertRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "resolved"
    alert.resolved_by = req.analyst_id
    alert.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/false-positive", response_model=AlertResponse)
async def mark_false_positive(alert_id: str, req: AcknowledgeRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "false_positive"
    alert.resolved_by = req.analyst_id
    alert.updated_at = datetime.now(timezone.utc)

    if alert.attacker_id:
        profile_result = await db.execute(
            select(AttackerProfileORM).where(AttackerProfileORM.id == alert.attacker_id)
        )
        profile = profile_result.scalar_one_or_none()
        if profile:
            profile.false_positive = True

    await db.commit()
    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/suppress", response_model=AlertResponse)
async def suppress_alert(alert_id: str, req: SuppressRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AlertORM).where(AlertORM.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.suppressed_until = datetime.now(timezone.utc) + timedelta(minutes=req.duration_minutes)
    alert.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return AlertResponse.model_validate(alert)
```

- [ ] **Step 4: Mount alerts router in main.py**

In `backend/app/main.py`, add the import and router mount. Add after the containment import:

```python
from app.routers import alerts
```

Add after the containment router mount:

```python
app.include_router(alerts.router, prefix="/api")
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_alerts_api.py -v`
Expected: All 8 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/alerts.py tests/test_alerts_api.py app/main.py
git commit -m "feat: add alerts API router with lifecycle endpoints"
```

---

### Task 7: Incidents API Router

**Files:**
- Create: `backend/app/routers/incidents.py`
- Test: `backend/tests/test_incidents_api.py`

- [ ] **Step 1: Write failing tests for incidents API**

Create `backend/tests/test_incidents_api.py`:

```python
import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import IncidentORM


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


async def _seed_incident(db, inc_id="inc1", severity="high", status="open"):
    inc = IncidentORM(
        id=inc_id, title=f"Incident {inc_id}", severity=severity, status=status,
        alert_ids=json.dumps(["a1"]), attacker_ids=json.dumps(["p1"]),
        escalation_level=severity, auto_escalated=False,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    db.add(inc)
    await db.commit()
    return inc


@pytest.mark.asyncio
async def test_list_incidents(client, db):
    await _seed_incident(db, "inc1")
    await _seed_incident(db, "inc2", severity="critical")
    resp = await client.get("/api/incidents")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_list_incidents_filter_severity(client, db):
    await _seed_incident(db, "inc1", severity="high")
    await _seed_incident(db, "inc2", severity="critical")
    resp = await client.get("/api/incidents?severity=critical")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["severity"] == "critical"


@pytest.mark.asyncio
async def test_get_incident(client, db):
    await _seed_incident(db, "inc1")
    resp = await client.get("/api/incidents/inc1")
    assert resp.status_code == 200
    assert resp.json()["id"] == "inc1"


@pytest.mark.asyncio
async def test_get_incident_not_found(client):
    resp = await client.get("/api/incidents/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_escalate_incident(client, db):
    await _seed_incident(db, "inc1", severity="high")
    resp = await client.post("/api/incidents/inc1/escalate", json={"analyst_id": "a1", "new_severity": "critical"})
    assert resp.status_code == 200
    assert resp.json()["severity"] == "critical"
    assert resp.json()["escalation_level"] == "critical"


@pytest.mark.asyncio
async def test_resolve_incident(client, db):
    await _seed_incident(db, "inc1")
    resp = await client.post("/api/incidents/inc1/resolve", json={"analyst_id": "a1", "resolution_notes": "Contained and mitigated"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "resolved"
    assert resp.json()["resolution_notes"] == "Contained and mitigated"
    assert resp.json()["resolved_at"] is not None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_incidents_api.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.routers.incidents'`

- [ ] **Step 3: Create incidents router**

Create `backend/app/routers/incidents.py`:

```python
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.enrichment import (
    EscalateIncidentRequest,
    IncidentORM,
    IncidentResponse,
    ResolveIncidentRequest,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=list[IncidentResponse])
async def list_incidents(
    status: str | None = None,
    severity: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(IncidentORM).order_by(IncidentORM.created_at.desc())
    if status:
        query = query.where(IncidentORM.status == status)
    if severity:
        query = query.where(IncidentORM.severity == severity)
    result = await db.execute(query)
    return [IncidentResponse.model_validate(i) for i in result.scalars().all()]


@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(incident_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(IncidentORM).where(IncidentORM.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return IncidentResponse.model_validate(incident)


@router.post("/{incident_id}/escalate", response_model=IncidentResponse)
async def escalate_incident(incident_id: str, req: EscalateIncidentRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(IncidentORM).where(IncidentORM.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident.severity = req.new_severity
    incident.escalation_level = req.new_severity
    incident.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return IncidentResponse.model_validate(incident)


@router.post("/{incident_id}/resolve", response_model=IncidentResponse)
async def resolve_incident(incident_id: str, req: ResolveIncidentRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(IncidentORM).where(IncidentORM.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident.status = "resolved"
    incident.resolved_at = datetime.now(timezone.utc)
    incident.resolution_notes = req.resolution_notes
    incident.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return IncidentResponse.model_validate(incident)
```

- [ ] **Step 4: Mount incidents router in main.py**

In `backend/app/main.py`, add the import:

```python
from app.routers import incidents
```

Add the router mount:

```python
app.include_router(incidents.router, prefix="/api")
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_incidents_api.py -v`
Expected: All 6 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/incidents.py tests/test_incidents_api.py app/main.py
git commit -m "feat: add incidents API router with escalation and resolution"
```

---

### Task 8: Attackers API Router

**Files:**
- Create: `backend/app/routers/attackers.py`
- Test: `backend/tests/test_attackers_api.py`

- [ ] **Step 1: Write failing tests for attackers API**

Create `backend/tests/test_attackers_api.py`:

```python
import json
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM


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


async def _seed_profile(db, pid="p1", ip="10.0.0.1", threat_score=0.5):
    profile = AttackerProfileORM(
        id=pid, ip_address=ip,
        first_seen=datetime.now(timezone.utc) - timedelta(days=7),
        last_seen=datetime.now(timezone.utc),
        total_events=20, threat_score=threat_score,
        geo_country="US", geo_city="NYC", geo_asn="AS15169",
        ttps=json.dumps([{"mitre_id": "T1110"}]),
        known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    )
    db.add(profile)
    await db.commit()
    return profile


async def _seed_session(db, sid="s1", attacker_id="p1"):
    session = AttackerSessionORM(
        id=sid, attacker_id=attacker_id, honeypot_id="cowrie-ssh-1",
        event_ids=json.dumps(["e1", "e2"]),
        started_at=datetime.now(timezone.utc) - timedelta(hours=2),
        techniques_observed=json.dumps([{"mitre_id": "T1110"}]),
        interaction_depth="deep", deception_awareness_score=0.3,
    )
    db.add(session)
    await db.commit()
    return session


@pytest.mark.asyncio
async def test_list_attackers(client, db):
    await _seed_profile(db, "p1", "10.0.0.1")
    await _seed_profile(db, "p2", "10.0.0.2", threat_score=0.9)
    resp = await client.get("/api/attackers")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_get_attacker(client, db):
    await _seed_profile(db, "p1")
    resp = await client.get("/api/attackers/p1")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ip_address"] == "10.0.0.1"
    assert data["threat_score"] == 0.5


@pytest.mark.asyncio
async def test_get_attacker_not_found(client):
    resp = await client.get("/api/attackers/nonexistent")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_get_attacker_sessions(client, db):
    await _seed_profile(db, "p1")
    await _seed_session(db, "s1", "p1")
    await _seed_session(db, "s2", "p1")
    resp = await client.get("/api/attackers/p1/sessions")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_add_attacker_note(client, db):
    await _seed_profile(db, "p1")
    resp = await client.post("/api/attackers/p1/notes", json={"analyst_id": "a1", "note": "Likely APT group"})
    assert resp.status_code == 200
    assert "Likely APT group" in resp.json()["notes"]


@pytest.mark.asyncio
async def test_mark_attacker_false_positive(client, db):
    await _seed_profile(db, "p1")
    resp = await client.post("/api/attackers/p1/false-positive", json={"analyst_id": "a1"})
    assert resp.status_code == 200
    assert resp.json()["false_positive"] is True
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_attackers_api.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.routers.attackers'`

- [ ] **Step 3: Create attackers router**

Create `backend/app/routers/attackers.py`:

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.enrichment import (
    AcknowledgeRequest,
    AttackerNoteRequest,
    AttackerProfileORM,
    AttackerProfileResponse,
    AttackerSessionORM,
    AttackerSessionResponse,
)

router = APIRouter(prefix="/attackers", tags=["attackers"])


@router.get("", response_model=list[AttackerProfileResponse])
async def list_attackers(
    sort_by: str = "last_seen",
    db: AsyncSession = Depends(get_db),
):
    order_col = getattr(AttackerProfileORM, sort_by, AttackerProfileORM.last_seen)
    query = select(AttackerProfileORM).order_by(order_col.desc())
    result = await db.execute(query)
    return [AttackerProfileResponse.model_validate(p) for p in result.scalars().all()]


@router.get("/{attacker_id}", response_model=AttackerProfileResponse)
async def get_attacker(attacker_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id))
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Attacker profile not found")
    return AttackerProfileResponse.model_validate(profile)


@router.get("/{attacker_id}/sessions", response_model=list[AttackerSessionResponse])
async def get_attacker_sessions(attacker_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(AttackerSessionORM)
        .where(AttackerSessionORM.attacker_id == attacker_id)
        .order_by(AttackerSessionORM.started_at.desc())
    )
    return [AttackerSessionResponse.model_validate(s) for s in result.scalars().all()]


@router.post("/{attacker_id}/notes", response_model=AttackerProfileResponse)
async def add_note(attacker_id: str, req: AttackerNoteRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id))
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Attacker profile not found")
    existing = profile.notes or ""
    prefix = f"\n[{req.analyst_id}] " if existing else f"[{req.analyst_id}] "
    profile.notes = existing + prefix + req.note
    await db.commit()
    return AttackerProfileResponse.model_validate(profile)


@router.post("/{attacker_id}/false-positive", response_model=AttackerProfileResponse)
async def mark_false_positive(attacker_id: str, req: AcknowledgeRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.id == attacker_id))
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Attacker profile not found")
    profile.false_positive = True
    await db.commit()
    return AttackerProfileResponse.model_validate(profile)
```

- [ ] **Step 4: Mount attackers router in main.py**

In `backend/app/main.py`, add the import:

```python
from app.routers import attackers
```

Add the router mount:

```python
app.include_router(attackers.router, prefix="/api")
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_attackers_api.py -v`
Expected: All 6 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/attackers.py tests/test_attackers_api.py app/main.py
git commit -m "feat: add attackers API router with profiles, sessions, and notes"
```

---

### Task 9: SIEM API Router

**Files:**
- Create: `backend/app/routers/siem.py`
- Test: `backend/tests/test_siem_api.py`

- [ ] **Step 1: Write failing tests for SIEM API**

Create `backend/tests/test_siem_api.py`:

```python
import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base, get_db
from app.models.enrichment import SIEMConnectorConfigORM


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


async def _seed_connector(db, cid="c1", name="Splunk Prod", ctype="splunk_hec"):
    conn = SIEMConnectorConfigORM(
        id=cid, name=name, connector_type=ctype,
        config=json.dumps({"endpoint": "https://splunk:8088", "token": "abc"}),
        enabled=True, health_status="healthy", error_count=0,
    )
    db.add(conn)
    await db.commit()
    return conn


@pytest.mark.asyncio
async def test_list_connectors(client, db):
    await _seed_connector(db, "c1", "Splunk")
    await _seed_connector(db, "c2", "Elastic", "elastic")
    resp = await client.get("/api/siem/connectors")
    assert resp.status_code == 200
    assert len(resp.json()) == 2


@pytest.mark.asyncio
async def test_create_connector(client):
    resp = await client.post("/api/siem/connectors", json={
        "name": "PagerDuty", "connector_type": "webhook",
        "config": {"url": "https://events.pagerduty.com"}, "enabled": True,
    })
    assert resp.status_code == 201
    assert resp.json()["name"] == "PagerDuty"
    assert resp.json()["connector_type"] == "webhook"


@pytest.mark.asyncio
async def test_create_connector_invalid_type(client):
    resp = await client.post("/api/siem/connectors", json={
        "name": "Bad", "connector_type": "invalid",
        "config": {}, "enabled": True,
    })
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_update_connector(client, db):
    await _seed_connector(db, "c1")
    resp = await client.put("/api/siem/connectors/c1", json={"name": "Splunk Updated", "enabled": False})
    assert resp.status_code == 200
    assert resp.json()["name"] == "Splunk Updated"
    assert resp.json()["enabled"] is False


@pytest.mark.asyncio
async def test_delete_connector(client, db):
    await _seed_connector(db, "c1")
    resp = await client.delete("/api/siem/connectors/c1")
    assert resp.status_code == 204
    # Verify it's gone
    resp = await client.get("/api/siem/connectors")
    assert len(resp.json()) == 0


@pytest.mark.asyncio
async def test_health_check_connector(client, db):
    await _seed_connector(db, "c1", ctype="webhook")
    with patch("app.services.siem.connectors.WebhookConnector.health_check", new_callable=AsyncMock) as mock_hc:
        mock_hc.return_value = "healthy"
        resp = await client.get("/api/siem/connectors/c1/health")
        assert resp.status_code == 200
        assert resp.json()["health_status"] == "healthy"


@pytest.mark.asyncio
async def test_test_connector(client, db):
    await _seed_connector(db, "c1", ctype="webhook")
    with patch("app.services.siem.connectors.WebhookConnector.dispatch", new_callable=AsyncMock) as mock_d:
        from app.services.siem.connectors import DispatchResult
        mock_d.return_value = DispatchResult(success=True)
        resp = await client.post("/api/siem/connectors/c1/test")
        assert resp.status_code == 200
        assert resp.json()["success"] is True
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_siem_api.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.routers.siem'`

- [ ] **Step 3: Create SIEM router**

Create `backend/app/routers/siem.py`:

```python
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import get_db
from app.models.enrichment import (
    AlertORM,
    SIEMConnectorConfigORM,
    SIEMConnectorCreate,
    SIEMConnectorResponse,
    SIEMConnectorUpdate,
)
from app.services.siem.connectors import CONNECTOR_CLASSES

router = APIRouter(prefix="/siem", tags=["siem"])


@router.get("/connectors", response_model=list[SIEMConnectorResponse])
async def list_connectors(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SIEMConnectorConfigORM))
    return [SIEMConnectorResponse.model_validate(c) for c in result.scalars().all()]


@router.post("/connectors", response_model=SIEMConnectorResponse, status_code=201)
async def create_connector(req: SIEMConnectorCreate, db: AsyncSession = Depends(get_db)):
    connector = SIEMConnectorConfigORM(
        id=str(uuid.uuid4()), name=req.name,
        connector_type=req.connector_type,
        config=json.dumps(req.config),
        enabled=req.enabled,
        health_status="healthy", error_count=0,
    )
    db.add(connector)
    await db.commit()
    return SIEMConnectorResponse.model_validate(connector)


@router.put("/connectors/{connector_id}", response_model=SIEMConnectorResponse)
async def update_connector(connector_id: str, req: SIEMConnectorUpdate, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found")
    if req.name is not None:
        connector.name = req.name
    if req.config is not None:
        connector.config = json.dumps(req.config)
    if req.enabled is not None:
        connector.enabled = req.enabled
    await db.commit()
    return SIEMConnectorResponse.model_validate(connector)


@router.delete("/connectors/{connector_id}", status_code=204)
async def delete_connector(connector_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Connector not found")
    await db.delete(connector)
    await db.commit()
    return Response(status_code=204)


@router.get("/connectors/{connector_id}/health")
async def health_check(connector_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == connector_id))
    config_orm = result.scalar_one_or_none()
    if not config_orm:
        raise HTTPException(status_code=404, detail="Connector not found")
    connector_cls = CONNECTOR_CLASSES.get(config_orm.connector_type)
    if not connector_cls:
        raise HTTPException(status_code=400, detail="Unknown connector type")
    config = json.loads(config_orm.config) if isinstance(config_orm.config, str) else config_orm.config
    connector = connector_cls(config)
    status = await connector.health_check()
    config_orm.health_status = status
    await db.commit()
    return {"connector_id": connector_id, "health_status": status}


@router.post("/connectors/{connector_id}/test")
async def test_connector(connector_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(SIEMConnectorConfigORM).where(SIEMConnectorConfigORM.id == connector_id))
    config_orm = result.scalar_one_or_none()
    if not config_orm:
        raise HTTPException(status_code=404, detail="Connector not found")
    connector_cls = CONNECTOR_CLASSES.get(config_orm.connector_type)
    if not connector_cls:
        raise HTTPException(status_code=400, detail="Unknown connector type")
    config = json.loads(config_orm.config) if isinstance(config_orm.config, str) else config_orm.config
    connector = connector_cls(config)

    # Create a test alert
    test_alert = AlertORM(
        id="test-" + str(uuid.uuid4()), title="Test alert from SIEM connector test",
        severity="low", status="resolved",
        source_event_ids=json.dumps([]), enrichment_data=json.dumps({"test": True}),
        correlation_rule="test", dedup_hash="test",
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    payload = await connector.serialize(test_alert, None)
    dispatch_result = await connector.dispatch(payload)
    return {"success": dispatch_result.success, "error": dispatch_result.error}
```

- [ ] **Step 4: Mount SIEM router in main.py**

In `backend/app/main.py`, add the import:

```python
from app.routers import siem
```

Add the router mount:

```python
app.include_router(siem.router, prefix="/api")
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd backend && poetry run pytest tests/test_siem_api.py -v`
Expected: All 7 tests PASS

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/siem.py tests/test_siem_api.py app/main.py
git commit -m "feat: add SIEM connector management API"
```

---

### Task 10: Pipeline Integration and Background Tasks

**Files:**
- Modify: `backend/app/routers/events.py:18-36` (wire enrichment pipeline into event ingestion)
- Modify: `backend/app/main.py:66-76` (add background tasks)
- Test: `backend/tests/test_pipeline_integration.py`

- [ ] **Step 1: Write failing integration test**

Create `backend/tests/test_pipeline_integration.py`:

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
from app.models.enrichment import AlertORM, AttackerProfileORM, AttackerSessionORM, IncidentORM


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
async def test_event_ingestion_creates_attacker_profile(client, db):
    resp = await client.post("/api/events", json={
        "event_type": "ssh_brute_force",
        "source": "10.0.0.99",
        "severity": "high",
        "payload": {"honeypot_id": "cowrie-1", "attempts": 100},
    })
    assert resp.status_code == 201

    # Attacker profile should be created
    result = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "10.0.0.99"))
    profile = result.scalar_one()
    assert profile.total_events == 1


@pytest.mark.asyncio
async def test_event_ingestion_creates_alert(client, db):
    resp = await client.post("/api/events", json={
        "event_type": "ssh_brute_force",
        "source": "10.0.0.99",
        "severity": "high",
        "payload": {"honeypot_id": "cowrie-1"},
    })
    assert resp.status_code == 201

    result = await db.execute(select(AlertORM))
    alerts = list(result.scalars().all())
    assert len(alerts) >= 1
    assert alerts[0].status == "open"


@pytest.mark.asyncio
async def test_event_ingestion_creates_session(client, db):
    resp = await client.post("/api/events", json={
        "event_type": "honeypot_interaction",
        "source": "10.0.0.99",
        "severity": "medium",
        "payload": {"honeypot_id": "cowrie-1", "interaction_depth": "deep"},
    })
    assert resp.status_code == 201

    result = await db.execute(select(AttackerSessionORM))
    sessions = list(result.scalars().all())
    assert len(sessions) == 1
    assert sessions[0].interaction_depth == "deep"


@pytest.mark.asyncio
async def test_event_ingestion_creates_incident(client, db):
    resp = await client.post("/api/events", json={
        "event_type": "ssh_brute_force",
        "source": "10.0.0.99",
        "severity": "high",
        "payload": {"honeypot_id": "cowrie-1"},
    })
    assert resp.status_code == 201

    result = await db.execute(select(IncidentORM))
    incidents = list(result.scalars().all())
    assert len(incidents) >= 1


@pytest.mark.asyncio
async def test_full_pipeline_end_to_end(client, db):
    # Submit event
    resp = await client.post("/api/events", json={
        "event_type": "ssh_brute_force",
        "source": "192.168.50.100",
        "severity": "high",
        "payload": {"honeypot_id": "cowrie-1", "attempts": 200},
    })
    assert resp.status_code == 201

    # Check attacker profile exists
    profiles = await db.execute(select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "192.168.50.100"))
    profile = profiles.scalar_one()

    # Check alert exists
    alerts = await db.execute(select(AlertORM).where(AlertORM.attacker_id == profile.id))
    alert = alerts.scalar_one()
    assert alert.severity in ("high", "critical")

    # Check incident exists
    incidents = await db.execute(select(IncidentORM).where(IncidentORM.id == alert.incident_id))
    incident = incidents.scalar_one()
    assert incident.status == "open"

    # Verify alerts API returns it
    alerts_resp = await client.get("/api/alerts")
    assert alerts_resp.status_code == 200
    assert len(alerts_resp.json()) >= 1

    # Verify attacker API returns it
    attacker_resp = await client.get(f"/api/attackers/{profile.id}")
    assert attacker_resp.status_code == 200
    assert attacker_resp.json()["ip_address"] == "192.168.50.100"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_pipeline_integration.py -v`
Expected: FAIL — enrichment pipeline not wired into events router

- [ ] **Step 3: Wire enrichment pipeline into event ingestion**

Replace the `ingest_event` function in `backend/app/routers/events.py` with:

```python
@router.post("", response_model=EventResponse, status_code=201)
async def ingest_event(event: EventCreate, db: AsyncSession = Depends(get_db)):
    orm = EventORM(
        id=str(uuid.uuid4()), event_type=event.event_type,
        source=event.source, severity=event.severity,
        payload=json.dumps(event.payload), processed=False,
    )
    db.add(orm)
    await db.commit()

    audit_file = Path(settings.audit_log_file)
    logger = AuditLogger(db, audit_file)
    engine = PlaybookEngine(db, logger)
    engine.load_playbooks()
    event_dict = {"event_type": event.event_type, "source": event.source, "severity": event.severity, "payload": event.payload}
    await engine.process_event(event_dict)

    # Enrichment pipeline
    from app.services.enrichment.pipeline import EnrichmentPipeline
    from app.services.correlation.engine import CorrelationEngine
    from app.services.alert_manager import AlertManager
    from app.services.siem.dispatch_router import DispatchRouter

    enrichment = EnrichmentPipeline(db)
    enriched = await enrichment.enrich(event_dict)

    correlation = CorrelationEngine(db)
    match = await correlation.evaluate(enriched)

    alert_mgr = AlertManager(db)
    alert = await alert_mgr.process(enriched, match)

    dispatch = DispatchRouter(db)
    await dispatch.dispatch(alert, None)

    orm.processed = True
    await db.commit()
    return EventResponse.model_validate(orm)
```

- [ ] **Step 4: Add background tasks to main.py**

Add after the `_check_containment_expirations` function in `backend/app/main.py`:

```python
async def _dispatch_pending_alerts():
    from app.services.siem.dispatch_router import DispatchRouter
    from app.models.enrichment import AlertORM
    from sqlalchemy import select
    while True:
        try:
            async with async_session_factory() as db:
                result = await db.execute(
                    select(AlertORM).where(AlertORM.status == "open").limit(50)
                )
                alerts = list(result.scalars().all())
                if alerts:
                    router = DispatchRouter(db)
                    for alert in alerts:
                        await router.dispatch(alert, None)
        except Exception:
            pass
        await asyncio.sleep(settings.siem_dispatch_interval)


async def _auto_escalate_incidents():
    from app.models.enrichment import IncidentORM, AlertORM
    from sqlalchemy import select
    import json
    while True:
        try:
            async with async_session_factory() as db:
                result = await db.execute(
                    select(IncidentORM).where(
                        IncidentORM.status.in_(["open", "investigating"]),
                        IncidentORM.auto_escalated == False,
                    )
                )
                for incident in result.scalars().all():
                    alert_ids = json.loads(incident.alert_ids)
                    if len(alert_ids) >= settings.alert_auto_escalation_threshold:
                        # Check if enough are high severity
                        alert_result = await db.execute(
                            select(AlertORM).where(
                                AlertORM.id.in_(alert_ids),
                                AlertORM.severity == "high",
                            )
                        )
                        high_count = len(list(alert_result.scalars().all()))
                        if high_count >= settings.alert_auto_escalation_threshold:
                            incident.severity = "critical"
                            incident.escalation_level = "critical"
                            incident.auto_escalated = True
                await db.commit()
        except Exception:
            pass
        await asyncio.sleep(settings.incident_escalation_interval)
```

Update the `lifespan` function to include the new background tasks:

```python
@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    poll_task = asyncio.create_task(_poll_events())
    timeout_task = asyncio.create_task(_check_approval_timeouts())
    containment_task = asyncio.create_task(_check_containment_expirations())
    dispatch_task = asyncio.create_task(_dispatch_pending_alerts())
    escalation_task = asyncio.create_task(_auto_escalate_incidents())
    yield
    poll_task.cancel()
    timeout_task.cancel()
    containment_task.cancel()
    dispatch_task.cancel()
    escalation_task.cancel()
```

- [ ] **Step 5: Run integration tests**

Run: `cd backend && poetry run pytest tests/test_pipeline_integration.py -v`
Expected: All 5 tests PASS

- [ ] **Step 6: Run full test suite**

Run: `cd backend && poetry run pytest -v`
Expected: All tests PASS (previous 84 + new enrichment tests)

- [ ] **Step 7: Commit**

```bash
cd backend && git add app/routers/events.py app/main.py tests/test_pipeline_integration.py
git commit -m "feat: wire enrichment pipeline into event ingestion with background tasks"
```

---

### Task 11: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Update CLAUDE.md with enrichment system documentation**

Add the enrichment system section under the Containment System section in `CLAUDE.md`:

```markdown
- **Incident Enrichment & Alerting**:
  - `app/services/enrichment/pipeline.py` — 4-stage enrichment pipeline orchestrator
  - `app/services/enrichment/providers.py` — GeoIP, historical, threat intel, TTP classifier providers
  - `app/services/correlation/engine.py` — correlation engine with 5 built-in rules
  - `app/services/correlation/rules.py` — MultiHoneypot, RapidEscalation, KnownThreatActor, LateralMovement, DeceptionAware
  - `app/services/alert_manager.py` — alert dedup, aggregation, incident grouping, false positive feedback
  - `app/services/siem/connectors.py` — Splunk HEC, Elastic, Syslog/CEF, Webhook connectors
  - `app/services/siem/dispatch_router.py` — routes alerts to enabled SIEM connectors
  - `app/routers/alerts.py` — alert lifecycle API (list, acknowledge, resolve, false-positive, suppress)
  - `app/routers/incidents.py` — incident management API (list, escalate, resolve)
  - `app/routers/attackers.py` — attacker intelligence API (profiles, sessions, notes)
  - `app/routers/siem.py` — SIEM connector management API (CRUD, health, test)
  - `app/models/enrichment.py` — AttackerProfile, AttackerSession, Alert, Incident, SIEMConnectorConfig models
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with incident enrichment & alerting documentation"
```
