"""Tests for the enrichment pipeline and providers."""

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AttackerProfileORM, AttackerSessionORM
from app.services.enrichment.pipeline import EnrichmentPipeline, EnrichmentResult
from app.services.enrichment.providers import (
    EnrichmentFragment,
    GeoIPProvider,
    HistoricalProvider,
    ThreatIntelProvider,
    TTPClassifier,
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


# ---------------------------------------------------------------------------
# GeoIP Provider
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_geoip_provider_returns_fragment():
    provider = GeoIPProvider()
    event = {"source_ip": "192.168.1.50"}
    result = await provider.enrich(event, None)
    assert isinstance(result, EnrichmentFragment)
    assert result.provider_name == "geoip"
    assert result.data["is_private"] is True


# ---------------------------------------------------------------------------
# Historical Provider
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_historical_provider_no_prior_activity(db):
    provider = HistoricalProvider(db)
    event = {"source_ip": "10.0.0.99"}
    result = await provider.enrich(event, None)
    assert result.provider_name == "historical"
    assert result.data["total_prior_events"] == 0
    assert result.data["prior_honeypots"] == []


@pytest.mark.asyncio
async def test_historical_provider_with_prior_activity(db):
    now = datetime.now(timezone.utc)
    profile = AttackerProfileORM(
        id=str(uuid.uuid4()),
        ip_address="10.0.0.5",
        first_seen=now - timedelta(days=3),
        last_seen=now,
        total_events=7,
        threat_score=0.4,
        ttps=json.dumps(["T1110"]),
        known_threat_intel="{}",
        is_known_malicious=False,
        false_positive=False,
    )
    db.add(profile)
    session = AttackerSessionORM(
        id=str(uuid.uuid4()),
        attacker_id=profile.id,
        honeypot_id="hp-001",
        event_ids=json.dumps(["e1"]),
        started_at=now,
        techniques_observed=json.dumps(["T1110"]),
        interaction_depth="shallow",
        deception_awareness_score=0.0,
    )
    db.add(session)
    await db.commit()

    provider = HistoricalProvider(db)
    event = {"source_ip": "10.0.0.5"}
    result = await provider.enrich(event, None)
    assert result.data["total_prior_events"] == 7
    assert "hp-001" in result.data["prior_honeypots"]
    assert "T1110" in result.data["known_ttps"]
    assert result.data["days_active"] == 3


# ---------------------------------------------------------------------------
# TTP Classifier
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_ttp_classifier_ssh_brute_force():
    classifier = TTPClassifier()
    event = {"event_type": "ssh_brute_force"}
    result = await classifier.enrich(event, None)
    assert "T1110" in result.data["techniques"]


@pytest.mark.asyncio
async def test_ttp_classifier_port_scan():
    classifier = TTPClassifier()
    event = {"event_type": "port_scan"}
    result = await classifier.enrich(event, None)
    assert "T1046" in result.data["techniques"]


@pytest.mark.asyncio
async def test_ttp_classifier_lateral_movement():
    classifier = TTPClassifier()
    event = {"event_type": "lateral_movement"}
    result = await classifier.enrich(event, None)
    assert "T1021" in result.data["techniques"]


@pytest.mark.asyncio
async def test_ttp_classifier_deep_interaction_adds_deception_technique():
    classifier = TTPClassifier()
    event = {"event_type": "honeypot_interaction", "interaction_depth": "deep"}
    result = await classifier.enrich(event, None)
    assert "T1595" in result.data["techniques"]
    assert "deception:interaction-depth" in result.data["techniques"]


# ---------------------------------------------------------------------------
# Threat Intel Provider
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_threat_intel_provider_cached_result():
    provider = ThreatIntelProvider()
    profile = AttackerProfileORM(
        id=str(uuid.uuid4()),
        ip_address="8.8.8.8",
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        total_events=1,
        threat_score=0.5,
        ttps="[]",
        known_threat_intel=json.dumps({"source": "abuse_ipdb", "reports": 42, "cached_at": datetime.now(timezone.utc).isoformat()}),
        is_known_malicious=True,
        false_positive=False,
    )
    event = {"source_ip": "8.8.8.8"}
    result = await provider.enrich(event, profile)
    assert result.data["cached"] is True
    assert result.data["is_known_malicious"] is True
    assert result.data["intel"]["source"] == "abuse_ipdb"


@pytest.mark.asyncio
async def test_threat_intel_provider_no_profile_returns_empty():
    provider = ThreatIntelProvider()
    event = {"source_ip": "1.2.3.4"}
    result = await provider.enrich(event, None)
    assert result.data["cached"] is False
    assert result.data["is_known_malicious"] is False
    assert result.data["intel"] == {}


# ---------------------------------------------------------------------------
# Full Pipeline
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pipeline_creates_attacker_profile(db):
    pipeline = EnrichmentPipeline(db)
    event = {
        "source_ip": "10.0.0.77",
        "event_type": "port_scan",
        "honeypot_id": "hp-100",
        "event_id": "evt-1",
    }
    result = await pipeline.enrich(event)
    assert isinstance(result, EnrichmentResult)
    assert result.attacker_ip == "10.0.0.77"
    assert result.attacker_profile_id is not None

    # Verify DB
    row = await db.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "10.0.0.77")
    )
    profile = row.scalar_one()
    assert profile.total_events == 1


@pytest.mark.asyncio
async def test_pipeline_updates_existing_profile(db):
    pipeline = EnrichmentPipeline(db)
    event1 = {
        "source_ip": "10.0.0.88",
        "event_type": "ssh_brute_force",
        "honeypot_id": "hp-200",
        "event_id": "evt-a",
    }
    await pipeline.enrich(event1)

    event2 = {
        "source_ip": "10.0.0.88",
        "event_type": "lateral_movement",
        "honeypot_id": "hp-201",
        "event_id": "evt-b",
    }
    await pipeline.enrich(event2)

    row = await db.execute(
        select(AttackerProfileORM).where(AttackerProfileORM.ip_address == "10.0.0.88")
    )
    profile = row.scalar_one()
    assert profile.total_events == 2


@pytest.mark.asyncio
async def test_pipeline_creates_session(db):
    pipeline = EnrichmentPipeline(db)
    event = {
        "source_ip": "10.0.0.99",
        "event_type": "honeypot_interaction",
        "honeypot_id": "hp-300",
        "event_id": "evt-s1",
        "interaction_depth": "deep",
    }
    result = await pipeline.enrich(event)

    rows = await db.execute(
        select(AttackerSessionORM).where(
            AttackerSessionORM.attacker_id == result.attacker_profile_id
        )
    )
    sessions = list(rows.scalars().all())
    assert len(sessions) == 1
    assert sessions[0].honeypot_id == "hp-300"
