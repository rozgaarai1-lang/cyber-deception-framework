"""Tests for the correlation engine and rules."""

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.models.database import Base
from app.models.enrichment import AttackerSessionORM
from app.services.correlation.engine import CorrelationEngine
from app.services.correlation.rules import (
    CorrelationMatch,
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
    session_factory = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )
    async with session_factory() as session:
        yield session
    await engine.dispose()


def _make_enrichment_result(
    *,
    attacker_ip: str = "10.0.0.1",
    attacker_profile_id: str = "attacker-001",
    event: dict | None = None,
    fragments: list[EnrichmentFragment] | None = None,
    threat_score: float = 0.3,
    techniques: list[str] | None = None,
) -> EnrichmentResult:
    if event is None:
        event = {
            "event_id": str(uuid.uuid4()),
            "source_ip": attacker_ip,
            "event_type": "honeypot_interaction",
        }
    if fragments is None:
        fragments = [
            EnrichmentFragment(
                provider_name="threat_intel",
                data={"is_known_malicious": False, "cached": False, "intel": {}},
            ),
            EnrichmentFragment(
                provider_name="ttp_classifier",
                data={"techniques": techniques or []},
            ),
        ]
    return EnrichmentResult(
        attacker_ip=attacker_ip,
        attacker_profile_id=attacker_profile_id,
        event=event,
        fragments=fragments,
        threat_score=threat_score,
        techniques=techniques or [],
    )


# ---------------------------------------------------------------------------
# MultiHoneypotRule
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_multi_honeypot_triggers_with_two_honeypots(db):
    now = datetime.now(timezone.utc)
    profile_id = "attacker-001"

    # Seed two sessions with different honeypots
    for hp_id in ("hp-ssh-1", "hp-smb-2"):
        session = AttackerSessionORM(
            id=str(uuid.uuid4()),
            attacker_id=profile_id,
            honeypot_id=hp_id,
            event_ids="[]",
            started_at=now - timedelta(minutes=10),
            interaction_depth="shallow",
        )
        db.add(session)
    await db.flush()

    enriched = _make_enrichment_result(attacker_profile_id=profile_id)
    rule = MultiHoneypotRule(db)
    result = await rule.matches(enriched, [])

    assert result is not None
    assert result.rule_name == "multi_honeypot"
    assert result.severity_override == "high"


@pytest.mark.asyncio
async def test_multi_honeypot_no_trigger_single_honeypot(db):
    now = datetime.now(timezone.utc)
    profile_id = "attacker-002"

    session = AttackerSessionORM(
        id=str(uuid.uuid4()),
        attacker_id=profile_id,
        honeypot_id="hp-ssh-1",
        event_ids="[]",
        started_at=now - timedelta(minutes=10),
        interaction_depth="shallow",
    )
    db.add(session)
    await db.flush()

    enriched = _make_enrichment_result(attacker_profile_id=profile_id)
    rule = MultiHoneypotRule(db)
    result = await rule.matches(enriched, [])

    assert result is None


# ---------------------------------------------------------------------------
# KnownThreatActorRule
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_known_threat_actor_triggers():
    enriched = _make_enrichment_result(
        fragments=[
            EnrichmentFragment(
                provider_name="threat_intel",
                data={"is_known_malicious": True, "cached": True, "intel": {"source": "blocklist"}},
            ),
        ],
    )
    rule = KnownThreatActorRule()
    result = await rule.matches(enriched, [])

    assert result is not None
    assert result.rule_name == "known_threat_actor"
    assert result.severity_override == "high"


@pytest.mark.asyncio
async def test_known_threat_actor_no_trigger():
    enriched = _make_enrichment_result()
    rule = KnownThreatActorRule()
    result = await rule.matches(enriched, [])

    assert result is None


# ---------------------------------------------------------------------------
# RapidEscalationRule
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rapid_escalation_triggers(db):
    now = datetime.now(timezone.utc)
    profile_id = "attacker-003"

    # Seed a shallow session and a deep session within 15 min
    for depth in ("probe", "deep"):
        session = AttackerSessionORM(
            id=str(uuid.uuid4()),
            attacker_id=profile_id,
            honeypot_id="hp-ssh-1",
            event_ids="[]",
            started_at=now - timedelta(minutes=5),
            interaction_depth=depth,
        )
        db.add(session)
    await db.flush()

    enriched = _make_enrichment_result(attacker_profile_id=profile_id)
    rule = RapidEscalationRule(db)
    result = await rule.matches(enriched, [])

    assert result is not None
    assert result.rule_name == "rapid_escalation"
    assert result.severity_override == "high"


# ---------------------------------------------------------------------------
# LateralMovementRule
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lateral_movement_triggers():
    event = {
        "event_id": "evt-lat-1",
        "source_ip": "10.0.0.1",
        "event_type": "lateral_movement",
        "payload": {"segments": ["seg-dmz", "seg-internal"]},
    }
    enriched = _make_enrichment_result(event=event)
    rule = LateralMovementRule()
    result = await rule.matches(enriched, [])

    assert result is not None
    assert result.rule_name == "lateral_movement"
    assert result.severity_override == "critical"


@pytest.mark.asyncio
async def test_lateral_movement_no_trigger_wrong_event_type():
    event = {
        "event_id": "evt-other-1",
        "source_ip": "10.0.0.1",
        "event_type": "port_scan",
        "payload": {"segments": ["seg-dmz", "seg-internal"]},
    }
    enriched = _make_enrichment_result(event=event)
    rule = LateralMovementRule()
    result = await rule.matches(enriched, [])

    assert result is None


# ---------------------------------------------------------------------------
# DeceptionAwareRule
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_deception_aware_triggers():
    enriched = _make_enrichment_result(
        techniques=["deception:awareness-indicator"],
        threat_score=0.8,
    )
    rule = DeceptionAwareRule()
    result = await rule.matches(enriched, [])

    assert result is not None
    assert result.rule_name == "deception_aware"
    assert result.severity_override == "high"


@pytest.mark.asyncio
async def test_deception_aware_no_trigger_low_score():
    enriched = _make_enrichment_result(
        techniques=["T1046"],
        threat_score=0.3,
    )
    rule = DeceptionAwareRule()
    result = await rule.matches(enriched, [])

    assert result is None


# ---------------------------------------------------------------------------
# CorrelationEngine
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_engine_returns_default_when_no_rules_match(db):
    enriched = _make_enrichment_result()
    engine = CorrelationEngine(db)
    result = await engine.evaluate(enriched)

    assert isinstance(result, CorrelationMatch)
    assert result.rule_name == "default"
    assert result.severity_override is None


@pytest.mark.asyncio
async def test_engine_returns_highest_severity(db):
    now = datetime.now(timezone.utc)
    profile_id = "attacker-004"

    # Seed sessions for multi-honeypot (severity=high)
    for hp_id in ("hp-1", "hp-2"):
        session = AttackerSessionORM(
            id=str(uuid.uuid4()),
            attacker_id=profile_id,
            honeypot_id=hp_id,
            event_ids="[]",
            started_at=now - timedelta(minutes=5),
            interaction_depth="shallow",
        )
        db.add(session)
    await db.flush()

    # Also trigger lateral_movement (severity=critical)
    event = {
        "event_id": "evt-multi-lat",
        "source_ip": "10.0.0.1",
        "event_type": "lateral_movement",
        "payload": {"segments": ["seg-a", "seg-b"]},
    }
    enriched = _make_enrichment_result(
        attacker_profile_id=profile_id,
        event=event,
    )
    engine = CorrelationEngine(db)
    result = await engine.evaluate(enriched)

    assert result.severity_override == "critical"
    assert result.rule_name == "lateral_movement"
