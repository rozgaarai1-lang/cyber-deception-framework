import json
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AttackerProfileORM
from app.services.engagement_adapter import (
    EngagementAdapter, get_engagement_profile, threat_tier,
)


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        yield session
    await engine.dispose()


def test_threat_tier_classification():
    assert threat_tier(0.0) == "low"
    assert threat_tier(0.29) == "low"
    assert threat_tier(0.3) == "medium"
    assert threat_tier(0.59) == "medium"
    assert threat_tier(0.6) == "high"
    assert threat_tier(0.79) == "high"
    assert threat_tier(0.8) == "apt"
    assert threat_tier(1.0) == "apt"


def test_engagement_profile_has_expected_keys():
    profile = get_engagement_profile(0.5)
    assert "tier" in profile
    assert "response_delay_ms" in profile
    assert "breadcrumb_density" in profile
    assert "session_timeout" in profile


def test_apt_gets_maximum_engagement():
    profile = get_engagement_profile(0.9)
    assert profile["tier"] == "apt"
    assert profile["response_delay_ms"] == 500
    assert profile["interaction_richness"] == "maximum"
    assert profile["session_timeout"] == 86400


@pytest.mark.asyncio
async def test_evaluate_unknown_attacker(db):
    adapter = EngagementAdapter(db)
    result = await adapter.evaluate("nonexistent")
    assert result["tier"] == "low"


@pytest.mark.asyncio
async def test_evaluate_high_threat(db):
    db.add(AttackerProfileORM(
        id="p1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=50, threat_score=0.85,
        ttps=json.dumps([{"mitre_id": "T1110"}, {"mitre_id": "T1021"}]),
        known_threat_intel=json.dumps({}),
        is_known_malicious=True, false_positive=False,
    ))
    await db.commit()
    adapter = EngagementAdapter(db)
    result = await adapter.evaluate("p1")
    assert result["tier"] == "apt"
    assert result["is_known_malicious"] is True
    assert result["ttps_count"] == 2


@pytest.mark.asyncio
async def test_should_deploy_additional_honeypots(db):
    db.add(AttackerProfileORM(
        id="p1", ip_address="10.0.0.1",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=10, threat_score=0.7,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    ))
    await db.commit()
    adapter = EngagementAdapter(db)
    assert await adapter.should_deploy_additional_honeypots("p1") is True


@pytest.mark.asyncio
async def test_low_threat_no_extra_honeypots(db):
    db.add(AttackerProfileORM(
        id="p2", ip_address="10.0.0.2",
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        total_events=2, threat_score=0.1,
        ttps=json.dumps([]), known_threat_intel=json.dumps({}),
        is_known_malicious=False, false_positive=False,
    ))
    await db.commit()
    adapter = EngagementAdapter(db)
    assert await adapter.should_deploy_additional_honeypots("p2") is False
