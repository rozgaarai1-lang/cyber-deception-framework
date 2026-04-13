"""Integration tests for the enrichment pipeline wired into event ingestion.

Tests the 4-stage pipeline at the service layer:
  Enrichment → Correlation → Alert Management → SIEM Dispatch
"""

import json

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import (
    AlertORM,
    AttackerProfileORM,
    AttackerSessionORM,
    IncidentORM,
)
from app.services.enrichment.pipeline import EnrichmentPipeline
from app.services.correlation.engine import CorrelationEngine
from app.services.alert_manager import AlertManager
from app.services.siem.dispatch_router import DispatchRouter


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot  # noqa: F401
    import app.models.response  # noqa: F401
    import app.models.containment  # noqa: F401
    import app.models.enrichment  # noqa: F401
    import app.models.auth  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _make_event(
    source_ip: str = "10.0.0.50",
    event_type: str = "login_attempt",
    severity: str = "medium",
    honeypot_id: str = "hp-1",
) -> dict:
    """Build a sample event dict used across tests."""
    return {
        "event_type": event_type,
        "source_ip": source_ip,
        "source": source_ip,
        "severity": severity,
        "honeypot_id": honeypot_id,
        "payload": {
            "honeypot_id": honeypot_id,
            "username": "admin",
            "password": "password123",
        },
    }


# ---------------------------------------------------------------------------
# Test 1: Enrichment creates an attacker profile
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_enrichment_creates_attacker_profile(db):
    pipeline = EnrichmentPipeline(db)
    event = _make_event(source_ip="10.0.0.50")

    result = await pipeline.enrich(event)

    assert result.attacker_ip == "10.0.0.50"
    assert result.attacker_profile_id is not None

    row = await db.execute(
        select(AttackerProfileORM).where(
            AttackerProfileORM.ip_address == "10.0.0.50"
        )
    )
    profile = row.scalar_one()
    assert profile.total_events == 1
    assert profile.ip_address == "10.0.0.50"


# ---------------------------------------------------------------------------
# Test 2: Enrichment creates a session
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_enrichment_creates_session(db):
    pipeline = EnrichmentPipeline(db)
    event = _make_event(source_ip="10.0.0.51", honeypot_id="hp-2")

    result = await pipeline.enrich(event)

    rows = await db.execute(
        select(AttackerSessionORM).where(
            AttackerSessionORM.attacker_id == result.attacker_profile_id
        )
    )
    sessions = list(rows.scalars().all())
    assert len(sessions) == 1
    assert sessions[0].honeypot_id == "hp-2"
    assert sessions[0].attacker_id == result.attacker_profile_id


# ---------------------------------------------------------------------------
# Test 3: Pipeline creates an alert (enrich → correlate → alert_mgr.process)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pipeline_creates_alert(db):
    pipeline = EnrichmentPipeline(db)
    correlation = CorrelationEngine(db)
    alert_mgr = AlertManager(db)

    event = _make_event(source_ip="10.0.0.52", severity="high")
    enriched = await pipeline.enrich(event)
    match = await correlation.evaluate(enriched)
    alert = await alert_mgr.process(enriched, match)

    assert isinstance(alert, AlertORM)
    assert alert.status == "open"
    assert alert.attacker_id == enriched.attacker_profile_id

    # Verify persisted in DB
    row = await db.execute(select(AlertORM).where(AlertORM.id == alert.id))
    persisted = row.scalar_one()
    assert persisted.severity in ("low", "medium", "high", "critical")


# ---------------------------------------------------------------------------
# Test 4: Deduplication — same event twice yields only 1 alert
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pipeline_dedup_alert(db):
    pipeline = EnrichmentPipeline(db)
    correlation = CorrelationEngine(db)
    alert_mgr = AlertManager(db)

    event = _make_event(source_ip="10.0.0.53", event_type="ssh_brute_force")

    # First pass
    enriched1 = await pipeline.enrich(event)
    match1 = await correlation.evaluate(enriched1)
    alert1 = await alert_mgr.process(enriched1, match1)

    # Second pass — same attacker IP + same correlation rule within dedup window
    enriched2 = await pipeline.enrich(event)
    match2 = await correlation.evaluate(enriched2)
    alert2 = await alert_mgr.process(enriched2, match2)

    # Should return the same alert (dedup)
    assert alert1.id == alert2.id

    # Only 1 alert row for this attacker
    rows = await db.execute(
        select(AlertORM).where(AlertORM.attacker_id == enriched1.attacker_profile_id)
    )
    alerts = list(rows.scalars().all())
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Test 5: Full end-to-end — all 4 stages produce profile + session + alert
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_full_pipeline_end_to_end(db):
    # Stage 1: Enrichment
    pipeline = EnrichmentPipeline(db)
    event = _make_event(
        source_ip="192.168.1.100",
        event_type="ssh_brute_force",
        severity="high",
        honeypot_id="cowrie-1",
    )
    enriched = await pipeline.enrich(event)

    # Stage 2: Correlation
    correlation = CorrelationEngine(db)
    match = await correlation.evaluate(enriched)
    assert match.rule_name is not None

    # Stage 3: Alert management
    alert_mgr = AlertManager(db)
    alert = await alert_mgr.process(enriched, match)

    # Stage 4: SIEM dispatch (no connectors configured — should not raise)
    dispatch = DispatchRouter(db)
    results = await dispatch.dispatch(alert, None)
    assert isinstance(results, list)

    # ---- Verify all artifacts exist in DB ----

    # Attacker profile
    profile_row = await db.execute(
        select(AttackerProfileORM).where(
            AttackerProfileORM.ip_address == "192.168.1.100"
        )
    )
    profile = profile_row.scalar_one()
    assert profile.total_events == 1
    assert profile.id == enriched.attacker_profile_id

    # Attacker session
    session_row = await db.execute(
        select(AttackerSessionORM).where(
            AttackerSessionORM.attacker_id == profile.id
        )
    )
    session = session_row.scalar_one()
    assert session.honeypot_id == "cowrie-1"

    # Alert
    alert_row = await db.execute(
        select(AlertORM).where(AlertORM.attacker_id == profile.id)
    )
    persisted_alert = alert_row.scalar_one()
    assert persisted_alert.status == "open"
    assert persisted_alert.incident_id is not None

    # Incident (created by alert manager)
    incident_row = await db.execute(
        select(IncidentORM).where(IncidentORM.id == persisted_alert.incident_id)
    )
    incident = incident_row.scalar_one()
    assert incident.status == "open"
    attacker_ids = json.loads(incident.attacker_ids)
    assert profile.id in attacker_ids
