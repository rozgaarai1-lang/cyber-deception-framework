"""Tests for AlertManager — dedup, aggregation, incident grouping, feedback."""

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.models.database import Base
from app.models.enrichment import AlertORM, AttackerProfileORM, IncidentORM
from app.services.alert_manager import AlertManager
from app.services.correlation.rules import CorrelationMatch
from app.services.enrichment.pipeline import EnrichmentResult
from app.services.enrichment.providers import EnrichmentFragment


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_enrichment(
    ip: str = "10.0.0.1",
    profile_id: str | None = None,
    event_type: str = "connection",
    severity: str = "medium",
    event_id: str | None = None,
) -> EnrichmentResult:
    return EnrichmentResult(
        attacker_ip=ip,
        attacker_profile_id=profile_id or str(uuid.uuid4()),
        event={
            "event_id": event_id or str(uuid.uuid4()),
            "source_ip": ip,
            "event_type": event_type,
            "severity": severity,
        },
        fragments=[
            EnrichmentFragment(provider_name="geoip", data={"country": "US"}),
        ],
        threat_score=0.5,
        techniques=[],
    )


def _make_correlation(
    rule_name: str = "multi_honeypot",
    severity: str | None = "high",
    grouping_key: str | None = None,
) -> CorrelationMatch:
    return CorrelationMatch(
        rule_name=rule_name,
        matched_event_ids=[str(uuid.uuid4())],
        severity_override=severity,
        incident_grouping_key=grouping_key or str(uuid.uuid4()),
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async_session = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session() as session:
        yield session
    await engine.dispose()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_alert_manager_creates_alert(db_session: AsyncSession):
    mgr = AlertManager(db_session)
    enriched = _make_enrichment()
    corr = _make_correlation(grouping_key=enriched.attacker_profile_id)

    alert = await mgr.process(enriched, corr)

    assert alert.id is not None
    assert alert.severity == "high"
    assert alert.status == "open"
    assert alert.correlation_rule == "multi_honeypot"
    assert alert.attacker_id == enriched.attacker_profile_id
    assert enriched.event["event_id"] in json.loads(alert.source_event_ids)


@pytest.mark.asyncio
async def test_alert_manager_deduplicates(db_session: AsyncSession):
    mgr = AlertManager(db_session)
    profile_id = str(uuid.uuid4())
    ip = "10.0.0.99"

    e1 = _make_enrichment(ip=ip, profile_id=profile_id)
    e2 = _make_enrichment(ip=ip, profile_id=profile_id)
    corr = _make_correlation(grouping_key=profile_id)

    a1 = await mgr.process(e1, corr)
    a2 = await mgr.process(e2, corr)

    assert a1.id == a2.id
    event_ids = json.loads(a2.source_event_ids)
    assert e1.event["event_id"] in event_ids
    assert e2.event["event_id"] in event_ids


@pytest.mark.asyncio
async def test_alert_manager_creates_incident(db_session: AsyncSession):
    mgr = AlertManager(db_session)
    profile_id = str(uuid.uuid4())
    enriched = _make_enrichment(profile_id=profile_id)
    corr = _make_correlation(grouping_key=profile_id)

    alert = await mgr.process(enriched, corr)

    assert alert.incident_id is not None
    from sqlalchemy import select
    result = await db_session.execute(
        select(IncidentORM).where(IncidentORM.id == alert.incident_id)
    )
    incident = result.scalar_one()
    assert alert.id in json.loads(incident.alert_ids)
    assert profile_id in json.loads(incident.attacker_ids)


@pytest.mark.asyncio
async def test_alert_manager_groups_into_existing_incident(db_session: AsyncSession):
    mgr = AlertManager(db_session)
    profile_id = str(uuid.uuid4())

    e1 = _make_enrichment(ip="10.0.0.5", profile_id=profile_id)
    c1 = _make_correlation(rule_name="rule_a", grouping_key=profile_id)
    a1 = await mgr.process(e1, c1)

    e2 = _make_enrichment(ip="10.0.0.5", profile_id=profile_id)
    c2 = _make_correlation(rule_name="rule_b", grouping_key=profile_id)
    a2 = await mgr.process(e2, c2)

    assert a1.incident_id == a2.incident_id


@pytest.mark.asyncio
async def test_alert_manager_respects_suppression(db_session: AsyncSession):
    mgr = AlertManager(db_session)
    ip = "10.0.0.50"
    profile_id = str(uuid.uuid4())

    e1 = _make_enrichment(ip=ip, profile_id=profile_id)
    corr = _make_correlation(grouping_key=profile_id)
    a1 = await mgr.process(e1, corr)

    # Suppress the alert
    a1.suppressed_until = datetime.now(timezone.utc) + timedelta(hours=1)
    a1.status = "suppressed"
    await db_session.commit()

    e2 = _make_enrichment(ip=ip, profile_id=profile_id)
    a2 = await mgr.process(e2, corr)

    assert a2.id == a1.id
    # Event should NOT have been appended
    event_ids = json.loads(a2.source_event_ids)
    assert e2.event["event_id"] not in event_ids


@pytest.mark.asyncio
async def test_alert_manager_auto_escalates_incident(db_session: AsyncSession):
    mgr = AlertManager(db_session)
    profile_id = str(uuid.uuid4())

    # Create 3 distinct high-severity alerts (different rules to avoid dedup)
    for i in range(3):
        enriched = _make_enrichment(ip=f"10.0.{i}.1", profile_id=profile_id)
        corr = _make_correlation(
            rule_name=f"rule_{i}",
            severity="high",
            grouping_key=profile_id,
        )
        alert = await mgr.process(enriched, corr)

    from sqlalchemy import select
    result = await db_session.execute(
        select(IncidentORM).where(IncidentORM.id == alert.incident_id)
    )
    incident = result.scalar_one()
    assert incident.severity == "critical"
    assert incident.auto_escalated is True


@pytest.mark.asyncio
async def test_alert_manager_default_correlation_uses_event_severity(db_session: AsyncSession):
    mgr = AlertManager(db_session)
    enriched = _make_enrichment(severity="low")
    corr = _make_correlation(severity=None, grouping_key=enriched.attacker_profile_id)

    alert = await mgr.process(enriched, corr)
    assert alert.severity == "low"


@pytest.mark.asyncio
async def test_mark_false_positive(db_session: AsyncSession):
    mgr = AlertManager(db_session)

    # Create attacker profile
    profile = AttackerProfileORM(
        id=str(uuid.uuid4()),
        ip_address="10.0.0.77",
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        total_events=1,
        threat_score=0.5,
    )
    db_session.add(profile)
    await db_session.flush()

    enriched = _make_enrichment(ip="10.0.0.77", profile_id=profile.id)
    corr = _make_correlation(grouping_key=profile.id)
    alert = await mgr.process(enriched, corr)

    result = await mgr.mark_false_positive(alert.id, "analyst-1")

    assert result.status == "false_positive"
    assert result.resolved_by == "analyst-1"

    from sqlalchemy import select
    prof_result = await db_session.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.id == profile.id)
    )
    updated_profile = prof_result.scalar_one()
    assert updated_profile.false_positive is True
